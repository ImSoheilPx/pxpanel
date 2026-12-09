package ssh

import (
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"

	"golang.org/x/crypto/ssh"
)

// The extra inbound settings (v1.0.22): settings round-trip, resolved defaults,
// validation, the per-connection enforcement primitives, and the reconcile rebind.
// Everything here is DB-free; the DB-backed e2e halves live in
// ssh_settings_integration_test.go (linux+cgo).

func TestSshExtraSettingsRoundTrip(t *testing.T) {
	const body = `{"userLimit":2,"userLimitStrategy":"reject","externalProxy":[],` +
		`"keepaliveInterval":15,"keepaliveCountMax":5,"maxSessions":4,"idleTimeout":120,` +
		`"loginGraceTime":45,"maxStartups":200,"unusedConnTimeout":600,` +
		`"bannerEnable":true,"banner":"welcome to the gateway","clients":[]}`
	var st sshSettings
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if st.KeepaliveInterval != 15 || st.KeepaliveCountMax != 5 || st.MaxSessions != 4 ||
		st.IdleTimeout != 120 || st.LoginGraceTime != 45 || st.MaxStartups != 200 ||
		st.UnusedConnTimeout != 600 || !st.BannerEnable ||
		st.Banner != "welcome to the gateway" {
		t.Fatalf("round-trip lost values: %+v", st)
	}

	out, err := json.Marshal(&st)
	if err != nil {
		t.Fatal(err)
	}
	var again map[string]any
	if err := json.Unmarshal(out, &again); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"keepaliveInterval", "keepaliveCountMax", "maxSessions",
		"idleTimeout", "loginGraceTime", "maxStartups", "unusedConnTimeout",
		"banner", "bannerEnable",
	} {
		if _, ok := again[key]; !ok {
			t.Errorf("marshalled settings lost %q: %s", key, out)
		}
	}
}

func TestSshPolicyDefaults(t *testing.T) {
	// All absent: keepalive/idle/maxSessions off (0), OpenSSH defaults for the
	// count and the grace window, no banner.
	p := policyFromSettings(&sshSettings{})
	if p.keepaliveInterval != 0 || p.idleTimeout != 0 || p.maxSessions != 0 {
		t.Errorf("off-settings resolved on: %+v", p)
	}
	if p.keepaliveCountMax != sshDefaultKeepaliveCountMax {
		t.Errorf("keepaliveCountMax = %d, want default %d", p.keepaliveCountMax, sshDefaultKeepaliveCountMax)
	}
	if p.loginGraceTime != sshDefaultLoginGraceTime {
		t.Errorf("loginGraceTime = %d, want default %d", p.loginGraceTime, sshDefaultLoginGraceTime)
	}
	if p.maxStartups != sshDefaultMaxStartups {
		t.Errorf("maxStartups = %d, want default %d", p.maxStartups, sshDefaultMaxStartups)
	}
	if p.unusedConnTimeout != 0 {
		t.Errorf("unusedConnTimeout = %d, want off (0)", p.unusedConnTimeout)
	}
	if _, ok := p.bannerText(); ok {
		t.Error("an absent banner must serve nothing")
	}

	// Negatives (an import/restore can carry them) clamp to their off/default
	// reading instead of breaking the time math downstream.
	pn := policyFromSettings(&sshSettings{
		KeepaliveInterval: -5, KeepaliveCountMax: -1, MaxSessions: -3,
		IdleTimeout: -7, LoginGraceTime: -9, MaxStartups: -11, UnusedConnTimeout: -13,
	})
	if pn.keepaliveInterval != 0 || pn.maxSessions != 0 || pn.idleTimeout != 0 {
		t.Errorf("negatives did not clamp: %+v", pn)
	}
	if pn.keepaliveCountMax != sshDefaultKeepaliveCountMax || pn.loginGraceTime != sshDefaultLoginGraceTime {
		t.Errorf("negative count/grace did not resolve to the defaults: %+v", pn)
	}
	if pn.maxStartups != sshDefaultMaxStartups {
		t.Errorf("negative maxStartups did not resolve to the default: %+v", pn)
	}
	if pn.unusedConnTimeout != 0 {
		t.Errorf("negative unusedConnTimeout did not clamp to off: %+v", pn)
	}

	// Explicit values survive.
	pv := policyFromSettings(&sshSettings{KeepaliveCountMax: 7, LoginGraceTime: 60, MaxSessions: 3, MaxStartups: 25, UnusedConnTimeout: 300})
	if pv.keepaliveCountMax != 7 || pv.loginGraceTime != 60 || pv.maxSessions != 3 ||
		pv.maxStartups != 25 || pv.unusedConnTimeout != 300 {
		t.Errorf("explicit values were overridden: %+v", pv)
	}
}

func TestSshBannerText(t *testing.T) {
	enabled := sshPolicy{bannerEnable: true, banner: "authorized use only"}
	if got, ok := enabled.bannerText(); !ok || got != "authorized use only" {
		t.Errorf("bannerText = %q,%v", got, ok)
	}
	// Disabled, blank, and enabled-but-blank all serve nothing.
	for name, p := range map[string]sshPolicy{
		"disabled":   {bannerEnable: false, banner: "text"},
		"blank":      {bannerEnable: true, banner: ""},
		"whitespace": {bannerEnable: true, banner: "   \n "},
	} {
		if _, ok := p.bannerText(); ok {
			t.Errorf("%s policy served a banner", name)
		}
	}
}

func TestSshValidateExtraSettings(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"all absent", `{"clients":[]}`, false},
		{"sane values", `{"keepaliveInterval":10,"keepaliveCountMax":3,"maxSessions":8,"idleTimeout":300,"loginGraceTime":30,"maxStartups":100,"unusedConnTimeout":600,"bannerEnable":true,"banner":"hi","clients":[]}`, false},
		{"zeros are the off/default reading", `{"keepaliveInterval":0,"keepaliveCountMax":0,"maxSessions":0,"idleTimeout":0,"loginGraceTime":0,"maxStartups":0,"unusedConnTimeout":0,"clients":[]}`, false},
		{"negative keepalive", `{"keepaliveInterval":-1,"clients":[]}`, true},
		{"negative idle", `{"idleTimeout":-1,"clients":[]}`, true},
		{"negative maxSessions", `{"maxSessions":-1,"clients":[]}`, true},
		{"negative maxStartups", `{"maxStartups":-1,"clients":[]}`, true},
		{"negative unusedConnTimeout", `{"unusedConnTimeout":-1,"clients":[]}`, true},
		{"keepaliveCountMax past bound", `{"keepaliveCountMax":65,"clients":[]}`, true},
		{"maxSessions past bound", `{"maxSessions":1025,"clients":[]}`, true},
		{"loginGraceTime past bound", `{"loginGraceTime":3601,"clients":[]}`, true},
		{"maxStartups past bound", `{"maxStartups":4097,"clients":[]}`, true},
		{"unusedConnTimeout past bound", `{"unusedConnTimeout":86401,"clients":[]}`, true},
		{"string where a number belongs", `{"keepaliveInterval":"","clients":[]}`, true},
		{"banner of the wrong type", `{"banner":5,"clients":[]}`, true},
		{"bannerEnable of the wrong type", `{"bannerEnable":"yes","clients":[]}`, true},
		{"oversized banner", fmt.Sprintf(`{"banner":"%s","clients":[]}`, bigBanner()), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSettings(tc.body)
			if tc.wantErr != (err != nil) {
				t.Errorf("ValidateSettings error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func bigBanner() string {
	b := make([]byte, sshMaxBannerBytes+1)
	for i := range b {
		b[i] = 'x'
	}
	return string(b)
}

func TestSshTryAdmitChannelCapsConcurrentChannels(t *testing.T) {
	sess := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}

	// Unlimited: every open fits.
	for i := 0; i < 100; i++ {
		if !sess.tryAdmitChannel(0) {
			t.Fatalf("channel %d refused with the cap off", i)
		}
	}

	// Capped at 2: the third open is refused, and releasing frees the slot.
	capped := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}
	if !capped.tryAdmitChannel(2) {
		t.Fatal("the first channel was refused under a cap of 2")
	}
	if !capped.tryAdmitChannel(2) {
		t.Fatal("the second channel was refused under a cap of 2")
	}
	if capped.tryAdmitChannel(2) {
		t.Fatal("the (max+1)th channel was admitted")
	}
	capped.releaseChannel()
	if !capped.tryAdmitChannel(2) {
		t.Fatal("a released slot was not reusable")
	}
}

// stubSSHConn is a minimal ssh.Conn so the keepalive loop can be driven without a
// wire. replyDelay >= probe window simulates a peer that never answers; replyErr
// simulates a transport that died.
type stubSSHConn struct {
	replyDelay time.Duration
	replyErr   error

	sendRequestErr error
	closed         atomic.Bool
}

func (c *stubSSHConn) User() string              { return "u" }
func (c *stubSSHConn) SessionID() []byte         { return nil }
func (c *stubSSHConn) ClientVersion() []byte     { return nil }
func (c *stubSSHConn) ServerVersion() []byte     { return nil }
func (c *stubSSHConn) RemoteAddr() net.Addr      { return nil }
func (c *stubSSHConn) LocalAddr() net.Addr       { return nil }
func (c *stubSSHConn) Read([]byte) (int, error)  { return 0, net.ErrClosed }
func (c *stubSSHConn) Write([]byte) (int, error) { return 0, net.ErrClosed }
func (c *stubSSHConn) Close() error              { c.closed.Store(true); return nil }
func (c *stubSSHConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, net.ErrClosed
}
func (c *stubSSHConn) Wait() error { return net.ErrClosed }
func (c *stubSSHConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	if c.sendRequestErr != nil {
		return false, nil, c.sendRequestErr
	}
	if c.replyDelay > 0 {
		time.Sleep(c.replyDelay)
	}
	return false, nil, c.replyErr
}

// A client that never answers: after countMax unanswered probes the connection is
// dropped. interval=80ms, countMax=2 -> drop within ~2 probes + 2 windows.
func TestSshKeepaliveLoopDropsAfterMissedProbes(t *testing.T) {
	conn := &stubSSHConn{replyDelay: time.Second} // answers (if ever) after the window
	dropped := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	start := time.Now()
	// The drop func is wired exactly as handleConn wires it: close the connection.
	go sshKeepaliveLoop(conn, 80*time.Millisecond, 2, done,
		func() { _ = conn.Close(); close(dropped) })

	select {
	case <-dropped:
		if !conn.closed.Load() {
			t.Error("loop dropped without closing the connection")
		}
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Errorf("dropped after %v; misses were not counted", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a client that never answers was not dropped within 2 probes")
	}
}

// A client that answers (any reply, failure included) is never dropped.
func TestSshKeepaliveLoopKeepsAnsweringClients(t *testing.T) {
	conn := &stubSSHConn{} // immediate reply, no error
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	dropped := make(chan struct{})

	go sshKeepaliveLoop(conn, 60*time.Millisecond, 2, done, func() { close(dropped) })

	// ~8 probe cycles: an answering client must still be connected. (Sleeps are
	// 100ms slices to keep every sleep under a second.)
	for i := 0; i < 8; i++ {
		select {
		case <-dropped:
			t.Fatal("an answering client was dropped")
		case <-time.After(100 * time.Millisecond):
		}
	}

	// A transport error (dead peer noticed by the mux) drops immediately.
	conn2 := &stubSSHConn{sendRequestErr: net.ErrClosed}
	done2 := make(chan struct{})
	t.Cleanup(func() { close(done2) })
	dropped2 := make(chan struct{})
	go sshKeepaliveLoop(conn2, 50*time.Millisecond, 3, done2, func() { close(dropped2) })
	select {
	case <-dropped2:
	case <-time.After(2 * time.Second):
		t.Fatal("a transport error did not drop the connection")
	}
}

func TestSshIdleWatchdogDropsIdleConnections(t *testing.T) {
	sess := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}
	sess.touch()
	dropped := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	start := time.Now()
	go sshIdleWatchdog(sess, 150*time.Millisecond, done, func() { close(dropped) })

	select {
	case <-dropped:
		// Dropped no sooner than the idle window itself, no later than a couple of
		// poll ticks after it.
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Errorf("dropped after %v, before the idle window elapsed", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an idle connection was not dropped")
	}
}

func TestSshIdleWatchdogSparesActiveConnections(t *testing.T) {
	sess := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}
	sess.touch()
	dropped := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	go sshIdleWatchdog(sess, 200*time.Millisecond, done, func() { close(dropped) })

	// Keep the connection busy past the timeout with 100ms activity bumps.
	for i := 0; i < 5; i++ {
		time.Sleep(100 * time.Millisecond)
		sess.touch()
	}
	select {
	case <-dropped:
		t.Fatal("an active connection was dropped")
	default:
	}
}

// An authenticated connection that has held no channel for the unused-connection
// window is dropped: the ghost-connection reaper.
func TestSshUnusedConnWatchdogDropsChannellessConnections(t *testing.T) {
	sess := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}
	dropped := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	start := time.Now()
	go sshUnusedConnWatchdog(sess, 150*time.Millisecond, done, func() { close(dropped) })

	select {
	case <-dropped:
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Errorf("dropped after %v, before the unused window elapsed", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a channel-less connection was not dropped")
	}
}

// A connection carrying channels is spared, and a connection whose channels
// drained gets a fresh unused clock instead of dropping for the old one.
func TestSshUnusedConnWatchdogSparesChannelHoldingConnections(t *testing.T) {
	sess := &sshSession{email: "a@t", inboundId: 1, done: make(chan struct{})}
	dropped := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	go sshUnusedConnWatchdog(sess, 200*time.Millisecond, done, func() { close(dropped) })

	// Channels open: no drop for the whole window (the idle watchdog governs
	// channel traffic, not this one).
	sess.channels.Store(1)
	for i := 0; i < 5; i++ {
		time.Sleep(100 * time.Millisecond)
		select {
		case <-dropped:
			t.Fatal("a connection with an open channel was dropped")
		default:
		}
	}

	// Channels drain: the unused clock restarts from the drain, so the window
	// that elapsed while idle does not fire immediately.
	sess.channels.Store(0)
	start := time.Now()
	select {
	case <-dropped:
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Errorf("dropped %v after the channels drained, before a fresh window", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a drained connection was never dropped")
	}
}

// MaxStartups drops the connection that arrives while the cap of mid-handshake
// connections is full, and frees the slot once a handshake finishes.
func TestSshMaxStartupsDropsOverflowingHandshakes(t *testing.T) {
	hk, err := generateSshHostKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(hk))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		// A dummy callback: NewServerConn refuses a config with no auth methods
		// at all, and this test only needs the handshake PARKED (the client
		// never sends its version), never completed.
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, fmt.Errorf("no auth in this test")
		},
	}
	cfg.AddHostKey(signer)
	srv := &sshServer{
		policy: sshPolicy{maxStartups: 1, loginGraceTime: 10},
		cfg:    cfg,
	}

	// Connection A: enters the handshake and blocks there (the client never
	// speaks), holding the single MaxStartups slot. A real loopback TCP pair:
	// net.Pipe's synchronous semantics deadlock the version exchange instead of
	// parking the handshake mid-read.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	aClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aClient.Close() })
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go sshMgr.handleConn(srv, a)
	for i := 0; i < 25; i++ {
		time.Sleep(10 * time.Millisecond)
		t.Logf("poll %d: pendingAuth=%d", i, srv.pendingAuth.Load())
	}

	// Connection B: arrives while the slot is held — dropped pre-handshake.
	b, bClient := net.Pipe()
	if srv.pendingAuth.Load() != 1 {
		t.Fatalf("pendingAuth = %d, want 1 while A is mid-handshake", srv.pendingAuth.Load())
	}
	sshMgr.handleConn(srv, b)
	if srv.pendingAuth.Load() != 1 {
		t.Fatalf("pendingAuth = %d after the overflow drop, want 1", srv.pendingAuth.Load())
	}
	// B was closed without a single handshake byte back: the read side sees EOF.
	if err := bClient.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
		buf := make([]byte, 1)
		if _, err := bClient.Read(buf); err == nil {
			t.Fatal("the overflowing connection was not closed pre-handshake")
		}
	}
	bClient.Close()

	// A's handshake ends (the client hangs up): the slot is released.
	aClient.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.pendingAuth.Load() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pendingAuth = %d after A's handshake ended, want 0", srv.pendingAuth.Load())
}

// TestSshReconcileRebindsOnSettingsChange drives reconcile without a database: the
// extra settings are snapshotted into the bound listener, so a changed value must
// stop the old listener and bind a fresh one, while an unrelated change (the
// client list) must not.
func TestSshReconcileRebindsOnSettingsChange(t *testing.T) {
	hk, err := generateSshHostKey()
	if err != nil {
		t.Fatal(err)
	}
	port := sshSettingsTestPort(t)
	id := 9700 + port%100 // unique per run, clear of the DB-backed tests' auto ids
	inbound := func(extra string) *model.Inbound {
		return &model.Inbound{
			Id: id, UserId: 1, Enable: true, Port: port,
			Protocol: defaults.ProtoSSH,
			Tag:      "inbound-ssh-rebind",
			Settings: fmt.Sprintf(`{"hostKey":%q,"clients":[]%s}`, hk, extra),
		}
	}

	svc := &SshService{}
	t.Cleanup(func() { sshMgr.stopAll() })

	sshMgr.reconcile(svc, []*model.Inbound{inbound("")})
	srv := sshServerById(id)
	if srv == nil {
		t.Fatal("no listener bound after reconcile")
	}
	if srv.policy.keepaliveCountMax != sshDefaultKeepaliveCountMax || srv.policy.loginGraceTime != sshDefaultLoginGraceTime {
		t.Errorf("bound policy did not resolve the defaults: %+v", srv.policy)
	}
	if srv.cfg.BannerCallback != nil {
		t.Error("a banner callback is installed while bannerEnable is off")
	}

	// A client-list change is enforced live (lookupAccount reads the DB); it must
	// NOT rebind.
	sshMgr.reconcile(svc, []*model.Inbound{inbound(`,"clients":[{"id":"a","password":"p","email":"a@t","enable":true}]`)})
	if srv2 := sshServerById(id); srv2 != srv {
		t.Fatal("a client-list change rebound the listener")
	}

	// A listener-affecting change must rebind, and the new snapshot must carry it.
	sshMgr.reconcile(svc, []*model.Inbound{inbound(`,"bannerEnable":true,"banner":"keep out","maxSessions":3,"loginGraceTime":11`)})
	rebound := sshServerById(id)
	if rebound == nil {
		t.Fatal("the listener vanished after the settings change")
	}
	if rebound == srv {
		t.Fatal("a changed keepalive/banner/grace setting did not rebind the listener")
	}
	if rebound.policy.maxSessions != 3 || rebound.policy.loginGraceTime != 11 ||
		rebound.policy.keepaliveCountMax != sshDefaultKeepaliveCountMax {
		t.Errorf("rebound policy lost the new values: %+v", rebound.policy)
	}
	if rebound.cfg == nil || rebound.cfg.BannerCallback == nil {
		t.Fatal("the rebound listener serves no banner")
	}
	// The closure ignores its argument (nil is safe); it must serve the snapshot's text.
	if got := rebound.cfg.BannerCallback(nil); got != "keep out" {
		t.Errorf("banner callback served %q, want %q", got, "keep out")
	}

	// Reverting to the same values as the first bind rebinds once more and resolves
	// back to the defaults.
	sshMgr.reconcile(svc, []*model.Inbound{inbound("")})
	if srv3 := sshServerById(id); srv3 == nil || srv3 == rebound {
		t.Fatal("reverting the settings did not rebind")
	}
}

// sshSettingsTestPort hands back a free loopback TCP port.
func sshSettingsTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	p := 0
	fmt.Sscanf(port, "%d", &p)
	return p
}

// sshServerById reads the manager's server map under its lock.
func sshServerById(id int) *sshServer {
	sshMgr.mu.Lock()
	defer sshMgr.mu.Unlock()
	return sshMgr.servers[id]
}
