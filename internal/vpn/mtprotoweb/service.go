// The protocol service: the in-binary relay listeners, their reconcile and
// the operations the panel's wiring (core settings, hooks, runtime) drives.
//
// The shape mirrors the SSH gateway: a zero-value-usable service whose state
// lives on the package-level manager, because the traffic job and the
// reconcile hooks drive zero-value copies. There is no bundled daemon, no
// kernel module, no nftables rule and no per-client tunnel IP: the listener
// binds, the sessions live in this process, and traffic accounting is
// deliberately skipped for v1 (no per-user auth exists to bill).
package mtprotoweb

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"
	vpnlog "github.com/ImSoheilPx/pxpanel/internal/vpn/log"
	"github.com/ImSoheilPx/pxpanel/internal/web/network"

	"gorm.io/gorm"
)

// ProtoName is the protocol string this package serves — the storage
// identity an inbound row carries (defaults.ProtoMTProtoWeb is the canonical
// const; this alias keeps the package's queries readable).
const ProtoName = defaults.ProtoMTProtoWeb

// vpnDB is the injected handle, named locally like the other protocol
// packages name it.
func vpnDB() *gorm.DB { return vpn.DB() }

// MtprotoWebService manages the MTProto-WEB protocol: one in-binary HTTPS
// relay + bridge listener per enabled inbound, splicing client streams into
// the panel's own mtproto sidecar.
type MtprotoWebService struct {
	// (ssh.SshService's zero-value shape: all live state is on mgr.)
}

// GetMtprotoWebInbounds returns every mtproto-web inbound.
func (s *MtprotoWebService) GetMtprotoWebInbounds() ([]*model.Inbound, error) {
	db := vpnDB()
	var inbounds []*model.Inbound
	if db == nil {
		return inbounds, nil
	}
	err := db.Model(model.Inbound{}).Where("protocol = ?", ProtoName).Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return inbounds, nil
}

// ParseSettings decodes one inbound's settings blob.
func (s *MtprotoWebService) ParseSettings(inbound *model.Inbound) (*Settings, error) {
	return ParseSettings(inbound)
}

// BridgeURL derives the profile's shareable bridge URL (https://H/?bridge=cap).
// The frontend renders it next to the tg:// deep link; the capability is a
// pure function of the stored secret and host.
func (s *MtprotoWebService) BridgeURL(inbound *model.Inbound) (string, error) {
	settings, err := ParseSettings(inbound)
	if err != nil {
		return "", err
	}
	host := strings.TrimSpace(settings.Host)
	if host == "" {
		host = strings.TrimSpace(inbound.Listen)
	}
	if host == "" || host == "0.0.0.0" {
		return "", fmt.Errorf("mtproto-web inbound %d has no host", inbound.Id)
	}
	capability, err := CapabilityFromHex(host, settings.Secret)
	if err != nil {
		return "", err
	}
	scheme := "https"
	if !settings.TLSEnable {
		scheme = "http"
	}
	return scheme + "://" + host + "/?bridge=" + capability, nil
}

// InitMtprotoWeb brings the relay stack up at panel start.
func (s *MtprotoWebService) InitMtprotoWeb() {
	inbounds, err := s.GetMtprotoWebInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	if err := s.RestartServices(); err != nil {
		vpnlog.Warning("MTProto-Web: failed to start services:", err)
	}
}

// RestartServices reconciles the running in-process listeners with the
// enabled inbounds: it binds a listener for each enabled inbound and closes
// any that are no longer wanted or whose serving fingerprint changed. Live
// sessions of a rebound profile are closed (a changed bridge capability or
// backend invalidates every carrier session on it).
func (s *MtprotoWebService) RestartServices() error {
	inbounds, err := s.GetMtprotoWebInbounds()
	if err != nil {
		return err
	}
	mgr.reconcile(inbounds)
	return nil
}

// EnsureServicesRunning starts any enabled inbound's listener that is down,
// without stopping the others (the client-only hook's start-if-down step).
func (s *MtprotoWebService) EnsureServicesRunning() error {
	inbounds, err := s.GetMtprotoWebInbounds()
	if err != nil {
		return err
	}
	for _, in := range inbounds {
		if !in.Enable {
			continue
		}
		if mgr.listenerRunning(in.Id) {
			continue
		}
		mgr.startOne(in)
	}
	return nil
}

// StopServices closes every relay listener and every session on them.
func (s *MtprotoWebService) StopServices() error {
	mgr.stopAll()
	return nil
}

// SetupRouting is a no-op: the relay is a userspace splicer with no tunnel,
// so there are no nftables rules or kernel modules. Kept for shape parity.
func (s *MtprotoWebService) SetupRouting() error { return nil }

// KillDisabledSessions is a no-op for v1: the relay has no per-user
// accounts, so there is nothing to disable or bill. (Traffic accounting is
// deliberately skipped; see the package comment.)
func (s *MtprotoWebService) KillDisabledSessions() {}

// Available reports whether the relay can run here: it is in-binary Go, so
// always.
func (s *MtprotoWebService) Available() bool { return true }

// AnyRunning reports whether any relay listener is bound (the "core running"
// signal the status card uses).
func (s *MtprotoWebService) AnyRunning() bool { return mgr.anyRunning() }

// CloseInbound stops one inbound's listener and its sessions (the runtime
// delete path). Missing listeners are fine: idempotent.
func (s *MtprotoWebService) CloseInbound(id int) { mgr.stopOne(id) }

// ----------------------------------------------------------------------- //
//  Listener manager
// ----------------------------------------------------------------------- //

// listener is one bound relay listener for one inbound.
type listener struct {
	inboundId int
	port      int
	prof      *profile
	ln        net.Listener
	srv       *http.Server
	closing   atomic.Bool
}

// reconcile binds a listener for each enabled inbound and closes any that
// are no longer wanted or whose fingerprint changed.
func (m *manager) reconcile(inbounds []*model.Inbound) {
	desired := map[int]*model.Inbound{}
	for _, in := range inbounds {
		if in.Enable {
			desired[in.Id] = in
		}
	}

	// Stop listeners no longer wanted or serving a changed profile.
	m.mu.Lock()
	var toStop []*listener
	for id, ln := range m.listeners {
		in, ok := desired[id]
		if !ok {
			toStop = append(toStop, ln)
			continue
		}
		prof, err := buildProfile(in)
		if err != nil {
			// A profile the panel can no longer build (bad secret) stops its
			// listener loudly.
			vpnlog.Warning("MTProto-Web: inbound", id, "no longer builds a profile:", err)
			toStop = append(toStop, ln)
			continue
		}
		if prof.fingerprint != ln.prof.fingerprint {
			toStop = append(toStop, ln)
		}
	}
	for _, ln := range toStop {
		delete(m.listeners, ln.inboundId)
	}
	m.mu.Unlock()
	for _, ln := range toStop {
		ln.close()
		m.closeProfileSessions(ln.prof)
	}

	// Start listeners that should be running but are not.
	for id, in := range desired {
		if m.listenerRunning(id) {
			continue
		}
		m.startOne(in)
	}
}

// buildProfile resolves one inbound's serving context.
func buildProfile(inbound *model.Inbound) (*profile, error) {
	settings, err := ParseSettings(inbound)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(settings.Host)
	if host == "" {
		return nil, fmt.Errorf("mtproto-web inbound %d has no host", inbound.Id)
	}
	secret, err := SecretBytesFromHex(settings.Secret)
	if err != nil {
		return nil, err
	}
	backendPort := settings.EffectiveBackendPort()
	maxSessions := settings.MaxSessionsOr()
	prof := &profile{
		inboundId:   inbound.Id,
		port:        inbound.Port,
		host:        host,
		capability:  BridgeCapability(host, secret),
		carrierMode: settings.EffectiveCarrierMode(),
		maskTitle:   settings.MaskTitle,
		tlsEnable:   settings.TLSEnable,
		backendPort: backendPort,
		maxSessions: maxSessions,
		idleTimeout: DefaultSessionIdleTimeout,
	}
	prof.fingerprint = settings.fingerprint(inbound.Port, backendPort)
	return prof, nil
}

// listenerRunning reports whether the inbound currently has a bound listener.
func (m *manager) listenerRunning(id int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.listeners[id]
	return ok
}

// startOne binds one inbound's relay listener (the start path of reconcile).
func (m *manager) startOne(inbound *model.Inbound) {
	prof, err := buildProfile(inbound)
	if err != nil {
		vpnlog.Warning("MTProto-Web: failed to build the profile for inbound",
			inbound.Id, ":", err)
		return
	}
	ln, err := listenRelay(prof)
	if err != nil {
		vpnlog.Warning("MTProto-Web: failed to bind inbound", inbound.Id,
			"port", inbound.Port, ":", err)
		return
	}
	m.mu.Lock()
	if _, exists := m.listeners[prof.inboundId]; exists {
		m.mu.Unlock()
		ln.close()
		return
	}
	m.listeners[prof.inboundId] = ln
	m.mu.Unlock()
	vpnlog.Info("MTProto-Web: listening on port", prof.port, "for inbound", prof.inboundId,
		"(carrier", prof.carrierMode+", backend 127.0.0.1:"+fmt.Sprint(prof.backendPort)+")")
}

// listenRelay binds and serves one profile. TLS is terminated here when the
// settings ask for it; a cert the panel cannot load is a bind failure, never
// a silent plain-HTTP downgrade.
func listenRelay(prof *profile) (*listener, error) {
	var lc net.ListenConfig
	address := fmt.Sprintf(":%d", prof.port)
	ln, err := lc.Listen(context.Background(), "tcp", address)
	if err != nil {
		return nil, err
	}
	if prof.tlsEnable {
		// The profile carries the file paths; load them at bind time so a
		// missing or corrupt pair is loud here.
		settings, perr := profileTLSPaths(prof)
		if perr != nil {
			_ = ln.Close()
			return nil, perr
		}
		cert, terr := tls.LoadX509KeyPair(settings.CertFile, settings.KeyFile)
		if terr != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("mtproto-web TLS pair: %w", terr)
		}
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
	}
	listener := &listener{inboundId: prof.inboundId, port: prof.port, prof: prof, ln: ln}
	listener.srv = &http.Server{
		Handler: &relayHandler{prof: prof},
		// Only the header read is bounded: the carrier's long polls and the
		// upgraded WebSocket own the connection afterwards.
		ReadHeaderTimeout: 10 * time.Second,
	}
	go serve(listener)
	return listener, nil
}

// serve runs one listener's HTTP loop until it closes, through the panel's
// network wrapper (unexpected failures get logged centrally; a normal
// Shutdown stays silent). The listener's own closing flag is already folded
// into the server lifecycle, so nothing extra is checked here.
func serve(l *listener) {
	network.ServeHTTP(l.srv, l.ln, "MTProto-Web listener for inbound "+strconv.Itoa(l.inboundId))
}

// profileTLSPaths re-reads the stored settings for the certificate paths (the
// profile itself carries only the boolean).
func profileTLSPaths(prof *profile) (*Settings, error) {
	db := vpnDB()
	if db == nil {
		return nil, fmt.Errorf("mtproto-web: no database to read the TLS paths from")
	}
	var row model.Inbound
	if err := db.Select("id", "settings").First(&row, prof.inboundId).Error; err != nil {
		return nil, err
	}
	return ParseSettings(&row)
}

// close stops one listener, its server and every session bound to its
// profile.
func (l *listener) close() {
	l.closing.Store(true)
	if l.ln != nil {
		_ = l.ln.Close()
	}
	if l.srv != nil {
		_ = l.srv.Close()
	}
}

// stopOne stops one inbound's listener and its sessions.
func (m *manager) stopOne(id int) {
	m.mu.Lock()
	ln, ok := m.listeners[id]
	if ok {
		delete(m.listeners, id)
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	ln.close()
	m.closeProfileSessions(ln.prof)
}

// stopAll closes every listener and every session (StopServices).
func (m *manager) stopAll() {
	m.mu.Lock()
	listeners := make([]*listener, 0, len(m.listeners))
	for _, ln := range m.listeners {
		listeners = append(listeners, ln)
	}
	m.listeners = map[int]*listener{}
	sessions := make([]*Session, 0, len(m.sessions))
	for _, sess := range m.sessions {
		sessions = append(sessions, sess)
	}
	m.sessions = map[string]*Session{}
	m.mu.Unlock()
	for _, ln := range listeners {
		ln.close()
	}
	for _, sess := range sessions {
		sess.Close()
	}
}

// anyRunning reports whether any relay listener is bound.
func (m *manager) anyRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.listeners) > 0
}

// closeProfileSessions closes every session bound to one profile (a rebound
// or removed listener's sessions cannot survive: the carrier contract is a
// close, not a resume).
func (m *manager) closeProfileSessions(prof *profile) {
	m.mu.Lock()
	var doomed []*Session
	for token, sess := range m.sessions {
		if sess.profile == prof {
			doomed = append(doomed, sess)
			delete(m.sessions, token)
		}
	}
	m.mu.Unlock()
	for _, sess := range doomed {
		sess.Close()
	}
}
