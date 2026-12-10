// In-binary SSH gateway: the listener, session table and User-Limit enforcement.
// Ported verbatim from vpn-ui web/service/ssh_server.go (WAVE-2 P5); the seam
// rewrites (vpn.DB / vpnlog / internal xray+model) are documented in ssh.go's
// package comment.
package ssh

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	vpnlog "github.com/ImSoheilPx/pxpanel/internal/vpn/log"
	"github.com/ImSoheilPx/pxpanel/internal/xray"

	"golang.org/x/crypto/ssh"
)

// sshMgr is the package-level singleton that owns all live SSH state: the bound
// listeners, the per-account session table, and the per-account byte counters. It is
// a singleton (not SshService fields) because the traffic job drives a zero-value
// SshService copy, so the state must be shared package-wide, the same reason
// mtprotoCounters and procMgr are package globals.
var sshMgr = newSshManager()

type sshManager struct {
	mu       sync.Mutex
	servers  map[int]*sshServer                  // inboundId -> bound listener
	sessions map[string]map[*sshSession]struct{} // email -> live sessions
	counters map[sshAcctKey]*sshAcct             // (inboundId, email) -> byte counters
}

// sshAcctKey is what one counter measures: this account's bytes through THIS
// inbound's listener.
//
// Keyed by email alone, an account on two ssh inbounds had one counter and the tick
// emitted a single record with no inbound on it, so the panel could only ever show
// the pair's combined usage under one of them. The gateway always knows which
// listener a session arrived on (sshSession.inboundId), so there was never anything
// to resolve here - the id was simply being dropped.
//
// Sessions stay keyed by email: enforce() disables and trims per ACCOUNT, which is
// panel-wide by definition.
type sshAcctKey struct {
	inboundId int
	email     string
}

func newSshManager() *sshManager {
	return &sshManager{
		servers:  map[int]*sshServer{},
		sessions: map[string]map[*sshSession]struct{}{},
		counters: map[sshAcctKey]*sshAcct{},
	}
}

// sshAcct holds an account's byte counters. The atomics are incremented lock-free on
// every io.Copy chunk and swapped to zero by CollectTraffic once per tick.
type sshAcct struct {
	up   atomic.Int64
	down atomic.Int64
}

// sshServer is one bound SSH listener for one inbound.
type sshServer struct {
	inboundId int
	port      int
	hostKey   string    // the settings.hostKey this server was built with (restart on change)
	policy    sshPolicy // the listener-affecting settings snapshot (restart on change)
	socksPort int
	ln        net.Listener
	cfg       *ssh.ServerConfig
	svc       *SshService
	closing   atomic.Bool
	// pendingAuth counts connections currently inside the SSH handshake — the
	// MaxStartups guard's population. Bumped when a connection is accepted,
	// released the moment the handshake finishes (success or failure), so an
	// authenticated connection stops competing with new ones.
	pendingAuth atomic.Int64
}

// sshSession is one live authenticated SSH connection.
type sshSession struct {
	inboundId int
	email     string
	srcIP     string
	since     time.Time
	conn      *ssh.ServerConn
	acct      *sshAcct

	// Per-connection state for the extra inbound settings (v1.0.22):
	//   - channels counts in-flight direct-tcpip channels against the snapshot's
	//     maxSessions cap; bumped by the chans loop (single goroutine, so the
	//     check-and-count needs no lock) and released when the channel's handler
	//     returns.
	//   - lastActive is the last instant any channel carried traffic, unix nanos;
	//     bumped by the activity-wrapping readers, read by the idle watchdog.
	//     Keepalive probes deliberately do NOT bump it: idleTimeout means idle
	//     CHANNELS, not a mute connection.
	//   - done is closed when handleConn tears the connection down, stopping the
	//     per-connection watchdog goroutines.
	channels   atomic.Int64
	lastActive atomic.Int64
	done       chan struct{}
}

// tryAdmitChannel counts a new direct-tcpip channel against the connection's
// maxSessions cap (0 = unlimited) and reports whether it fits. Called only from
// handleConn's chans loop — a single goroutine — so check-and-count is atomic by
// construction; the matching release happens when the channel's handler returns.
func (s *sshSession) tryAdmitChannel(maxSessions int) bool {
	if maxSessions <= 0 {
		return true
	}
	for {
		cur := s.channels.Load()
		if cur >= int64(maxSessions) {
			return false
		}
		if s.channels.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// releaseChannel frees one channel slot when its handler is done.
func (s *sshSession) releaseChannel() {
	s.channels.Add(-1)
}

// touch records that this connection's channels just carried traffic (any
// direction): the idle watchdog's clock.
func (s *sshSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

// activityReader wraps one relay-side reader so every byte that moves through a
// channel counts as activity. It deliberately adds nothing to the byte accounting
// (copyCount and the udpgw relay keep their count-before-write/send semantics);
// it only feeds the idle clock.
type activityReader struct {
	r    io.Reader
	sess *sshSession
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.sess.touch()
	}
	return n, err
}

// activityChannel is the same wrapper shaped as an ssh.Channel, so the udpgw
// handler (which reads its wire protocol straight off the channel) feeds the idle
// clock too, without touching ssh_udpgw.go.
type activityChannel struct {
	ssh.Channel
	sess *sshSession
}

func (c *activityChannel) Read(p []byte) (int, error) {
	n, err := c.Channel.Read(p)
	if n > 0 {
		c.sess.touch()
	}
	return n, err
}

// reconcile binds a listener for each enabled inbound and closes any that are no
// longer wanted or whose port/host key changed. Runs under the manager lock only for
// the map bookkeeping; the actual Listen happens outside it.
func (m *sshManager) reconcile(svc *SshService, inbounds []*model.Inbound) {
	desired := map[int]*model.Inbound{}
	for _, in := range inbounds {
		if in.Enable {
			desired[in.Id] = in
		}
	}

	// Stop servers no longer wanted, or whose port/host key/extra settings changed
	// (a rebind). The extra settings are enforced from the snapshot below, so a
	// changed keepalive/maxSessions/idle/grace/banner value must rebind to take
	// effect — enforcing them live instead would leave every connection that was
	// already through the handshake on the old rules forever.
	m.mu.Lock()
	var toStop []*sshServer
	for id, srv := range m.servers {
		in, ok := desired[id]
		if !ok {
			toStop = append(toStop, srv)
			continue
		}
		settings, err := svc.parseSettings(in)
		if err != nil {
			continue
		}
		if in.Port != srv.port || settings.HostKey != srv.hostKey || policyFromSettings(settings) != srv.policy {
			toStop = append(toStop, srv)
		}
	}
	for _, srv := range toStop {
		delete(m.servers, srv.inboundId)
	}
	m.mu.Unlock()
	for _, srv := range toStop {
		srv.close()
	}

	// Start servers that should be running but are not.
	for id, in := range desired {
		m.mu.Lock()
		_, running := m.servers[id]
		m.mu.Unlock()
		if running {
			continue
		}
		srv, err := m.startServer(svc, in)
		if err != nil {
			vpnlog.Warning("SSH: failed to bind inbound", id, "port", in.Port, ":", err)
			continue
		}
		m.mu.Lock()
		m.servers[id] = srv
		m.mu.Unlock()
	}
}

// startServer builds the ssh.ServerConfig and binds the listener for one inbound.
func (m *sshManager) startServer(svc *SshService, inbound *model.Inbound) (*sshServer, error) {
	settings, err := svc.parseSettings(inbound)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey([]byte(settings.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host key parse: %w", err)
	}

	policy := policyFromSettings(settings)
	srv := &sshServer{
		inboundId: inbound.Id,
		port:      inbound.Port,
		hostKey:   settings.HostKey,
		policy:    policy,
		socksPort: svc.GetSocksPort(inbound),
		svc:       svc,
	}

	cfg := &ssh.ServerConfig{
		MaxAuthTries: 6,
		// Password only for v1. The callback reads the DB live (lookupAccount), so a
		// client add/edit/disable takes effect with no restart.
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			acct, ok := svc.lookupAccount(inbound.Id, conn.User(), string(password))
			if !ok {
				return nil, fmt.Errorf("ssh: authentication failed")
			}
			// The routing/accounting identity travels in Permissions, read back from
			// ServerConn.Permissions after the handshake (never trust the last password
			// seen). Email is the account identity Xray routes by.
			return &ssh.Permissions{Extensions: map[string]string{"email": acct.Email}}, nil
		},
	}
	// The pre-auth banner, straight from the settings snapshot (OpenSSH's Banner).
	// The text is captured here rather than read through the closure so the served
	// banner is exactly the one this snapshot was built from. When the template
	// carries per-client placeholders, RenderBanner resolves them for the
	// identity the client already sent with its first auth attempt; a template
	// without placeholders renders to the same string either way.
	if text, ok := policy.bannerText(); ok {
		cfg.BannerCallback = func(conn ssh.ConnMetadata) string {
			user := ""
			if conn != nil {
				user = conn.User()
			}
			return svc.RenderBanner(inbound.Id, text, user)
		}
	}
	cfg.AddHostKey(signer)
	srv.cfg = cfg

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", inbound.Port))
	if err != nil {
		return nil, err
	}
	srv.ln = ln
	go m.acceptLoop(srv)
	vpnlog.Info("SSH: listening on port", inbound.Port, "for inbound", inbound.Id)
	return srv, nil
}

func (m *sshManager) acceptLoop(srv *sshServer) {
	for {
		conn, err := srv.ln.Accept()
		if err != nil {
			if srv.closing.Load() {
				return
			}
			// A non-temporary Accept error means the listener is gone.
			return
		}
		go m.handleConn(srv, conn)
	}
}

// handleConn runs the SSH handshake, enforces the User Limit, then serves the
// permitted channels. It is the whole per-connection lifecycle.
func (m *sshManager) handleConn(srv *sshServer, nConn net.Conn) {
	// TCP keepalive so a peer that dies without a FIN is detected and its session (and
	// its User-Limit slot) is released rather than lingering until the OS TCP timeout.
	if tcp, ok := nConn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	// MaxStartups: cap the concurrent connections held inside the handshake.
	// Beyond the cap the connection is dropped immediately — the same effect as
	// sshd refusing the accept, and the accept loop never blocks.
	if srv.policy.maxStartups > 0 {
		if srv.pendingAuth.Add(1) > int64(srv.policy.maxStartups) {
			srv.pendingAuth.Add(-1)
			nConn.Close()
			return
		}
	}
	releasePending := func() {
		if srv.policy.maxStartups > 0 {
			srv.pendingAuth.Add(-1)
		}
	}
	// Bound the handshake so a stalled peer cannot hold the goroutine forever —
	// the settings' loginGraceTime (default 30s; this used to be a hardcoded 20s).
	_ = nConn.SetDeadline(time.Now().Add(time.Duration(srv.policy.loginGraceTime) * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(nConn, srv.cfg)
	if err != nil {
		releasePending()
		nConn.Close()
		return
	}
	// The handshake is over (success or failure): this connection now holds a
	// User-Limit slot instead of competing with new ones for MaxStartups.
	releasePending()
	_ = nConn.SetDeadline(time.Time{})

	email := ""
	if sshConn.Permissions != nil {
		email = sshConn.Permissions.Extensions["email"]
	}
	if email == "" {
		sshConn.Close()
		return
	}
	srcIP := hostOnly(nConn.RemoteAddr().String())

	sess := &sshSession{
		inboundId: srv.inboundId,
		email:     email,
		srcIP:     srcIP,
		since:     time.Now(),
		conn:      sshConn,
		acct:      m.acctFor(srv.inboundId, email),
		done:      make(chan struct{}),
	}
	sess.touch()
	// Stops the watchdogs below when this connection ends for any reason. Registered
	// here so every return after this point releases them.
	defer close(sess.done)

	// User Limit: reject the (K+1)th distinct device, or admit and evict the oldest.
	// K is this ACCOUNT's, which is the inbound's unless the account carries a lower
	// cap of its own.
	k, strategy := srv.svc.accountLimit(srv.inboundId, email)
	evicted, ok := m.admit(sess, k, strategy)
	if !ok {
		sshConn.Close()
		return
	}
	for _, e := range evicted {
		e.conn.Close()
	}

	// Connection-hygiene watchdogs, each a no-op when its setting is off. Both die
	// via sess.done when the connection ends for any other reason, and both enforce
	// by closing the connection, which unblocks the chans loop below and runs the
	// normal teardown (session table removal, counters intact).
	if interval := time.Duration(srv.policy.keepaliveInterval) * time.Second; interval > 0 {
		go sshKeepaliveLoop(sshConn, interval, srv.policy.keepaliveCountMax, sess.done,
			func() { _ = sshConn.Close() })
	}
	if timeout := time.Duration(srv.policy.idleTimeout) * time.Second; timeout > 0 {
		go sshIdleWatchdog(sess, timeout, sess.done,
			func() { _ = sshConn.Close() })
	}
	if timeout := time.Duration(srv.policy.unusedConnTimeout) * time.Second; timeout > 0 {
		go sshUnusedConnWatchdog(sess, timeout, sess.done,
			func() { _ = sshConn.Close() })
	}

	// Reject every global request (WantReply -> false). This denies reverse
	// forwarding (tcpip-forward) and everything else; only direct-tcpip channels below
	// are served.
	go ssh.DiscardRequests(reqs)

	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			// Reject is best-effort: a dead transport has the same effect.
			_ = nc.Reject(ssh.Prohibited, "only direct-tcpip is permitted")
			continue
		}
		if !sess.tryAdmitChannel(srv.policy.maxSessions) {
			// Over the maxSessions cap: administratively prohibited, exactly what
			// OpenSSH answers when MaxSessions is exhausted.
			_ = nc.Reject(ssh.Prohibited, "too many concurrent channels (maxSessions)")
			continue
		}
		go m.handleDirectTCPIP(srv, sess, nc)
	}

	m.removeSession(sess)
	sshConn.Close()
}

// keepaliveRequest is the openssh-style global request name the server probes
// with. Clients answer unknown global requests with a failure reply, which is
// exactly what a liveness probe wants: a reply, of any kind.
const keepaliveRequest = "keepalive@openssh.com"

// sshKeepaliveLoop sends one want-reply keepalive every interval and drops the
// connection after countMax consecutive probes go unanswered (the OpenSSH
// ClientAliveInterval/ClientAliveCountMax contract, server-side, which
// golang.org/x/crypto/ssh has no built-in for).
//
// A reply of ANY kind — success or the failure an unknown-request answer is —
// proves the peer's transport is alive and resets the miss counter. A probe that
// is not answered within one interval counts as a miss; a transport error
// (SendRequest returns one the moment the mux notices a dead peer) drops
// immediately.
func sshKeepaliveLoop(conn ssh.Conn, interval time.Duration, countMax int, done <-chan struct{}, drop func()) {
	misses := 0
	for {
		select {
		case <-done:
			return
		case <-time.After(interval):
		}
		replied := make(chan error, 1)
		go func() {
			_, _, err := conn.SendRequest(keepaliveRequest, true, nil)
			replied <- err
		}()
		select {
		case err := <-replied:
			if err != nil {
				drop()
				return
			}
			misses = 0
		case <-time.After(interval):
			// The probe was sent but not answered in time. The SendRequest goroutine
			// stays blocked until the mux notices the dead peer or the connection
			// closes — dropping here (bounded at countMax misses) is what unblocks it.
			misses++
			if misses >= countMax {
				drop()
				return
			}
		}
	}
}

// sshIdleWatchdog drops the connection when its channels have carried no traffic
// for the whole timeout. The clock is sess.lastActive (fed by activityReader, so
// a byte in either direction is activity); keepalive probes are deliberately not
// activity. It polls at timeout/4, clamped so very short timeouts still work and
// very long ones do not spin.
func sshIdleWatchdog(sess *sshSession, timeout time.Duration, done <-chan struct{}, drop func()) {
	tick := timeout / 4
	if tick > 5*time.Second {
		tick = 5 * time.Second
	}
	if tick < 50*time.Millisecond {
		tick = 50 * time.Millisecond
	}
	for {
		select {
		case <-done:
			return
		case <-time.After(tick):
		}
		last := time.Unix(0, sess.lastActive.Load())
		if time.Since(last) >= timeout {
			drop()
			return
		}
	}
}

// sshUnusedConnWatchdog closes an authenticated connection that has held NO
// direct-tcpip channel at all for the timeout — OpenSSH 9.2's
// UnusedConnectionTimeout. Such a connection occupies its User-Limit device
// slot while the idle watchdog (which only watches channel traffic) never
// fires, so an app that authenticates and then sits silent parks a slot
// forever. The clock resets the moment any channel is open (or the connection
// ends via done); a previously idle connection goes back to watching only
// after its channels drain again.
func sshUnusedConnWatchdog(sess *sshSession, timeout time.Duration, done <-chan struct{}, drop func()) {
	tick := timeout / 4
	if tick > 5*time.Second {
		tick = 5 * time.Second
	}
	if tick < 50*time.Millisecond {
		tick = 50 * time.Millisecond
	}
	var zeroSince time.Time
	for {
		select {
		case <-done:
			return
		case <-time.After(tick):
		}
		if sess.channels.Load() > 0 {
			zeroSince = time.Time{}
			continue
		}
		if zeroSince.IsZero() {
			zeroSince = time.Now()
			continue
		}
		if time.Since(zeroSince) >= timeout {
			drop()
			return
		}
	}
}

// directTCPIP is the parsed payload of a direct-tcpip channel-open (RFC 4254 7.2).
type directTCPIP struct {
	destHost string
	destPort uint32
	origHost string
	origPort uint32
}

func parseDirectTCPIP(data []byte) (*directTCPIP, bool) {
	d := &directTCPIP{}
	var ok bool
	if d.destHost, data, ok = sshReadString(data); !ok {
		return nil, false
	}
	if d.destPort, data, ok = sshReadUint32(data); !ok {
		return nil, false
	}
	if d.origHost, data, ok = sshReadString(data); !ok {
		return nil, false
	}
	if d.origPort, _, ok = sshReadUint32(data); !ok {
		return nil, false
	}
	return d, true
}

func sshReadString(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", b, false
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint32(len(b)) < n {
		return "", b, false
	}
	return string(b[:n]), b[n:], true
}

func sshReadUint32(b []byte) (uint32, []byte, bool) {
	if len(b) < 4 {
		return 0, b, false
	}
	return binary.BigEndian.Uint32(b), b[4:], true
}

// handleDirectTCPIP serves one forwarded connection. A channel to the udpgw port is
// the UDP bridge; anything else is a plain TCP CONNECT dialed through Xray's socks
// inbound with the account email as the socks username (so Xray routes it per client).
func (m *sshManager) handleDirectTCPIP(srv *sshServer, sess *sshSession, nc ssh.NewChannel) {
	// The slot this channel holds (counted by tryAdmitChannel in the chans loop)
	// is held until this handler is done, whatever way it ends.
	defer sess.releaseChannel()

	d, ok := parseDirectTCPIP(nc.ExtraData())
	if !ok {
		_ = nc.Reject(ssh.ConnectionFailed, "bad direct-tcpip request")
		return
	}

	// UDP path: the client points its udpgw at the loopback udpgw port through the
	// SOCKS proxy, so a channel to that port carries the udpgw protocol, not TCP.
	if int(d.destPort) == sshUdpgwPort {
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(chReqs)
		m.handleUdpgw(srv, sess, &activityChannel{Channel: ch, sess: sess})
		return
	}

	upstream, err := dialSocksConnect(srv.socksPort, sess.email, d.destHost, int(d.destPort))
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "upstream dial failed")
		return
	}
	ch, chReqs, err := nc.Accept()
	if err != nil {
		upstream.Close()
		return
	}
	go ssh.DiscardRequests(chReqs)

	// client -> upstream is the account's UPLOAD; upstream -> client its DOWNLOAD.
	// Both readers are activity-wrapped (idle clock); the accounting inside
	// copyCount is untouched.
	done := make(chan struct{}, 2)
	go func() {
		copyCount(upstream, &activityReader{r: ch, sess: sess}, &sess.acct.up)
		if hc, ok := upstream.(interface{ CloseWrite() error }); ok {
			// Half-close is a courtesy signal; the full Close below is the one
			// that matters, so a failed CloseWrite is ignored.
			_ = hc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		copyCount(ch, &activityReader{r: upstream, sess: sess}, &sess.acct.down)
		_ = ch.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
	ch.Close()
	upstream.Close()
}

// copyCount copies src into dst, adding the number of bytes moved to ctr as they flow.
func copyCount(dst io.Writer, src io.Reader, ctr *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			// Count BEFORE the downstream write, not after: the reply to these
			// bytes can outrun this goroutine's next instruction (observed as a
			// zero up-count under -race parallel load), and a reader that swaps
			// the counters in that window would drop the chunk. If the write
			// then fails, the bytes never left, so take them back.
			ctr.Add(int64(n))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				ctr.Add(-int64(n))
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// admit applies the User Limit for one account. A device is a distinct client source
// IP. A new session from a known device is always allowed. A new device is allowed
// while under K; at K, "reject" refuses it and "accept" admits it and evicts the
// oldest device (all its sessions). k <= 0 means unlimited.
func (m *sshManager) admit(sess *sshSession, k int, strategy string) (evicted []*sshSession, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	set := m.sessions[sess.email]
	if set == nil {
		set = map[*sshSession]struct{}{}
		m.sessions[sess.email] = set
	}

	ipFirst := map[string]time.Time{}
	for s := range set {
		if t, seen := ipFirst[s.srcIP]; !seen || s.since.Before(t) {
			ipFirst[s.srcIP] = s.since
		}
	}
	_, sameDevice := ipFirst[sess.srcIP]
	if k <= 0 || sameDevice || len(ipFirst) < k {
		set[sess] = struct{}{}
		return nil, true
	}
	if strategy != "accept" {
		return nil, false
	}

	// accept: evict the oldest device (all sessions sharing its source IP).
	oldestIP := ""
	var oldestT time.Time
	for ip, t := range ipFirst {
		if oldestIP == "" || t.Before(oldestT) {
			oldestIP, oldestT = ip, t
		}
	}
	for s := range set {
		if s.srcIP == oldestIP {
			evicted = append(evicted, s)
			delete(set, s)
		}
	}
	set[sess] = struct{}{}
	return evicted, true
}

func (m *sshManager) removeSession(sess *sshSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if set := m.sessions[sess.email]; set != nil {
		delete(set, sess)
		if len(set) == 0 {
			delete(m.sessions, sess.email)
		}
	}
}

func (m *sshManager) acctFor(inboundId int, email string) *sshAcct {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sshAcctKey{inboundId: inboundId, email: email}
	a := m.counters[key]
	if a == nil {
		a = &sshAcct{}
		m.counters[key] = a
	}
	return a
}

// collect returns per-account usage since the last call (atomic read-and-reset) and
// prunes counters for accounts with no live sessions so the map cannot grow forever.
func (m *sshManager) collect() []*xray.ClientTraffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*xray.ClientTraffic
	for key, a := range m.counters {
		up := a.up.Swap(0)
		down := a.down.Swap(0)
		if up == 0 && down == 0 {
			if _, live := m.sessions[key.email]; !live {
				delete(m.counters, key)
			}
			continue
		}
		// One record per (inbound, account). addClientTraffic sums every record for
		// an email into the account total, so an account on two ssh inbounds is
		// billed the same as before and now splits correctly between them.
		out = append(out, &xray.ClientTraffic{Email: key.email, InboundId: key.inboundId, Up: up, Down: down})
	}
	return out
}

// enforce closes the sessions of disabled accounts and trims every account to its
// User Limit K (oldest devices out). Called each traffic tick, so a disable or a
// lowered K takes effect within a tick without a reconnect.
func (m *sshManager) enforce(svc *SshService, disabled map[string]bool) {
	var toClose []*sshSession
	m.mu.Lock()
	for email, set := range m.sessions {
		if len(set) == 0 {
			continue
		}
		if disabled[email] {
			for s := range set {
				toClose = append(toClose, s)
			}
			continue
		}
		inboundId := 0
		ipFirst := map[string]time.Time{}
		for s := range set {
			inboundId = s.inboundId
			if t, seen := ipFirst[s.srcIP]; !seen || s.since.Before(t) {
				ipFirst[s.srcIP] = s.since
			}
		}
		k, _ := svc.accountLimit(inboundId, email)
		if k <= 0 || len(ipFirst) <= k {
			continue
		}
		type ipt struct {
			ip string
			t  time.Time
		}
		arr := make([]ipt, 0, len(ipFirst))
		for ip, t := range ipFirst {
			arr = append(arr, ipt{ip, t})
		}
		sort.Slice(arr, func(i, j int) bool { return arr[i].t.Before(arr[j].t) })
		evictIP := map[string]bool{}
		for _, e := range arr[:len(arr)-k] {
			evictIP[e.ip] = true
		}
		for s := range set {
			if evictIP[s.srcIP] {
				toClose = append(toClose, s)
			}
		}
	}
	m.mu.Unlock()
	for _, s := range toClose {
		s.conn.Close()
	}
}

func (m *sshManager) anyRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.servers) > 0
}

func (m *sshManager) stopAll() {
	m.mu.Lock()
	servers := make([]*sshServer, 0, len(m.servers))
	for _, srv := range m.servers {
		servers = append(servers, srv)
	}
	m.servers = map[int]*sshServer{}
	m.mu.Unlock()
	for _, srv := range servers {
		srv.close()
	}
}

func (srv *sshServer) close() {
	srv.closing.Store(true)
	if srv.ln != nil {
		srv.ln.Close()
	}
}

// hostOnly strips the port from a host:port, returning just the host.
func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
