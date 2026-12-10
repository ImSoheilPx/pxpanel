// Package ssh is the SSH relay protocol: an in-binary Go SSH gateway (golang.org/x/
// crypto/ssh) with no bundled daemon, no kernel module, no nftables and no per-client
// tunnel IP. Ported from vpn-ui web/service/ssh.go, ssh_server.go, ssh_socks.go,
// ssh_udpgw.go and sshoutbound.go (module of the source fork — Sir-MmD's
// vpn-ui tree, WAVE-2 P5). Verbatim port with the import rewrite
// the source module -> github.com/ImSoheilPx/pxpanel and vpn-ui's
// web/service cross-calls re-pointed at the internal/vpn foundation seams:
//
//	database.GetDB()          -> vpn.DB()              (internal/vpn, injected handle)
//	logger.*                  -> vpnlog.*              (internal/vpn/log facade)
//	model.SSH                 -> defaults.ProtoSSH     ("ssh"; storage contract string)
//	InboundService.GetInbound -> s.getInbound          (same gorm First-by-id shape;
//	                             embedding InboundService would import internal/web)
//	accountKey(email)         -> accounts.AccountKeyOf (the shared identity normalizer)
//	normUserLimitStrategy / resolveUserLimitOverride
//	                          -> vpnrange.NormUserLimitStrategy / ResolveUserLimitOverride
//	config.GetVersion()       -> config.GetPanelVersion() (internal/config)
//	xray / json_util          -> internal/xray / internal/util/json_util (same shapes)
//
// Seams this wave defines for later waves (same hook conventions the foundation
// already uses):
//
//	settingsGetString/settingsSetString  — the `sshOutbounds` settings row lives in
//	  the settings KV table; direct gorm access with TODO(settings wave) to re-point
//	  at the settings service (caching + defaults map).
//	SetNeedRestartHook — Save/Delete must flag the Xray core for rebuild (vpn-ui:
//	  XrayService.SetToNeedRestart). TODO(xray plane wave): wire it.
//	ApplySshOutboundsWith — the pure half of vpn-ui XrayService.applySshOutbounds
//	  (web/service/xray.go): synthesizes the per-tunnel tagged `socks` outbound into
//	  the Xray template. TODO(xray plane wave): call it from GetXrayConfig exactly
//	  where vpn-ui did (the xray_sshoutbound_test.go port pins its behaviour here).
//
// TODO(controllers wave): call InitSsh/RestartServices/StopServices/
// CollectTraffic/KillDisabledSessions from the web server lifecycle and the traffic
// job (vpn-ui: startTask cron battery), pair GetSocksConfig into the Xray template
// (with UDP enabled — see GetSocksConfig), expose GET /:id/ssh-configs
// (RenderClientConfigs), and register ssh.ValidateSettings (validate.go) into the
// defaults.ValidateSettings dispatcher.
package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/util/common"
	"github.com/ImSoheilPx/pxpanel/internal/util/json_util"
	"github.com/ImSoheilPx/pxpanel/internal/xray"

	vpn "github.com/ImSoheilPx/pxpanel/internal/vpn"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/accounts"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"
	vpnlog "github.com/ImSoheilPx/pxpanel/internal/vpn/log"
	vpnrange "github.com/ImSoheilPx/pxpanel/internal/vpn/range"
)

// SshService manages the SSH protocol, an in-binary Go SSH gateway (no bundled
// daemon, no kernel module, no nftables, no per-client tunnel IP).
//
// SSH is the second RELAY protocol after MTProto, and shares its shape: a userspace
// terminator with no tunnel, so it deliberately does NOT touch vpnrange.go, gets no
// protocolBase, and stays out of the nft accounting path and BuildVpnEmailToIPMap. A
// client authenticates over SSH (username/password against the panel DB) and its
// forwarded connections egress through Xray via a loopback socks inbound, exactly
// like telemt: routing rides the RFC1929 socks username (the account email), so an
// operator's user:[email] rule resolves per client with no per-client IP.
//
// Where SSH BEATS MTProto: the server owns every net.Conn in-process, so it can
// enumerate live sessions and evict one. That gives it BOTH User-Limit strategies
// (reject and accept-evict-oldest), which the relay-delegated mtproto could not, and
// exact per-account byte accounting from io.Copy (no Prometheus scrape).
//
// All live state (listeners, session table, byte counters) lives in the package-level
// sshMgr singleton, NOT on this struct, because the traffic job drives a zero-value
// SshService copy (like mtprotoCounters / procMgr). The methods here are stateless DB
// helpers and thin delegations to sshMgr.
type SshService struct {
	// (vpn-ui embedded InboundService here for GetInbound; the port calls the
	// seam helper s.getInbound instead — see lookupAccount/accountLimit.)
}

// sshUdpgwPort is the loopback port a client points its badvpn-udpgw at (through the
// SOCKS proxy). A direct-tcpip channel to 127.0.0.1:sshUdpgwPort is not a real TCP
// connection: it carries the udpgw protocol, which the server terminates in-process
// and relays as SOCKS5 UDP ASSOCIATE through Xray. Any other channel is plain TCP.
const sshUdpgwPort = 7300

// sshSettings is the SSH slice of an inbound's Settings JSON.
//
// SSH is a relay, so there is NO addressing block (no ipRanges/dns/mtu) and no crypto
// material a client must carry (no psk/keys): the credential is a plain
// username/password. User Limit K and its strategy are inbound-level, like wg-c.
type sshSettings struct {
	// UserLimit is the inbound-level cap on simultaneous devices (distinct client
	// source IPs) per account. Same convention as the other protocols: 0 = no limit
	// (what the UI defaults a new inbound to), else 1..64. An ABSENT value is NOT 0:
	// nil = 1 (a legacy single-device inbound), which is why this is a *int.
	UserLimit         *int   `json:"userLimit"`
	UserLimitStrategy string `json:"userLimitStrategy"` // at the cap: "accept" (default, evict oldest) or "reject" (deny new device)

	// HostKey is the server's persisted ed25519 host key (PEM). The panel mints it on
	// first use and keeps it stable so a client's host-key pin holds across restarts.
	// It is server-managed and never shown in the UI.
	HostKey string `json:"hostKey"`

	// ExternalProxy lists alternate endpoints rendered into the generated client
	// config instead of this server's own address (a relay/CDN in front). Config-only;
	// the SSH server never reads it. Mirrors wg-c.
	ExternalProxy []sshExternalProxy `json:"externalProxy"`

	// --- extra inbound settings (v1.0.22) ---
	// Everything below tunes the in-binary gateway's connection hygiene. Each one is
	// snapshotted into the bound listener (sshServer.policy) and enforced per
	// connection from there; a change REBINDS the listener (see reconcile), so a
	// value is either fully in effect or not at all — never half-applied to
	// connections that happened to be live when the operator saved.
	//
	// The counts and timeouts follow OpenSSH's own knobs so an operator's intuition
	// transfers: keepaliveInterval/keepaliveCountMax are ClientAliveInterval/Count,
	// maxSessions is MaxSessions, idleTimeout is a strict idle disconnect, and
	// loginGraceTime is LoginGraceTime.

	// KeepaliveInterval, in seconds, is how often the SERVER probes each connection
	// with a keepalive@openssh.com global request (want-reply), so a client that
	// vanished without a FIN (dropped NAT mapping, killed device) is noticed within
	// KeepaliveCountMax probes instead of lingering until the TCP stack gives up.
	// 0 (default) = off. Replies, success or failure, count as alive.
	KeepaliveInterval int `json:"keepaliveInterval"` // 0 = off, else 1..86400
	// KeepaliveCountMax is how many consecutive UNANSWERED probes drop the
	// connection. 0/absent = the OpenSSH default of 3.
	KeepaliveCountMax int `json:"keepaliveCountMax"` // 0 = default (3), else 1..64
	// MaxSessions caps the concurrent direct-tcpip channels on ONE client
	// connection; excess channel opens are refused (administratively prohibited).
	// This gateway serves no session channels, so this is a direct cap on how many
	// parallel forwards one device may hold. 0 (default) = unlimited.
	MaxSessions int `json:"maxSessions"` // 0 = unlimited, else 1..1024
	// IdleTimeout, in seconds, closes a connection whose CHANNELS saw no traffic
	// for that long (keepalive probes are not traffic). 0 (default) = off.
	IdleTimeout int `json:"idleTimeout"` // 0 = off, else 1..86400
	// LoginGraceTime, in seconds, drops a TCP connection that has not finished
	// authenticating within that window. 0/absent = the default 30. Replaces the
	// hardcoded 20-second handshake deadline the gateway first shipped with.
	LoginGraceTime int `json:"loginGraceTime"` // 0 = default (30), else 1..3600
	// MaxStartups caps the concurrent UNAUTHENTICATED connections the listener
	// holds mid-handshake — OpenSSH's MaxStartups (its "full" bound; the
	// start:rate random early drop is not reproduced). A connection beyond the
	// cap is closed immediately instead of entering the handshake, so a
	// connection flood cannot park unbounded goroutines for LoginGraceTime
	// seconds each. 0/absent = the OpenSSH-inspired default of 100.
	MaxStartups int `json:"maxStartups"` // 0 = default (100), else 1..4096
	// UnusedConnTimeout, in seconds, closes an AUTHENTICATED connection that
	// has held no direct-tcpip channel at all for that long — OpenSSH 9.2's
	// UnusedConnectionTimeout. Such a connection occupies its User-Limit device
	// slot while the idle watchdog (which only watches channel traffic) never
	// fires; this is the ghost-connection reaper. 0/absent = off.
	UnusedConnTimeout int `json:"unusedConnTimeout"` // 0 = off, else 1..86400
	// Banner/BannerEnable: an operator text served to the client before
	// authentication (ServerConfig.BannerCallback). Empty or disabled serves
	// nothing. Mirrors OpenSSH's Banner, not a legal notice requirement — the
	// enable switch exists so the text can stay typed in while muted.
	Banner       string `json:"banner"` // served verbatim when BannerEnable
	BannerEnable bool   `json:"bannerEnable"`

	Clients []sshClient `json:"clients"`
}

// Listener-affecting settings defaults, in one place so the validator, the
// snapshot and the docs cannot drift apart.
const (
	// sshDefaultKeepaliveCountMax: OpenSSH drops after 3 unanswered probes.
	sshDefaultKeepaliveCountMax = 3
	// sshDefaultLoginGraceTime: OpenSSH's LoginGraceTime default.
	sshDefaultLoginGraceTime = 30
	// sshDefaultMaxStartups: the concurrent unauthenticated-connection cap the
	// listener enforces when the setting is absent — OpenSSH's MaxStartups
	// "full" upper bound.
	sshDefaultMaxStartups = 100
	// sshMaxBannerBytes bounds the banner text; it travels on the wire before auth
	// and a megabyte of it would be an amplification vector, not a notice.
	sshMaxBannerBytes = 4096
)

// sshPolicy is the listener-affecting slice of sshSettings, defaults resolved. It
// is a plain struct of scalars on purpose: sshServer holds a snapshot and
// reconcile compares it with ==, so "did a settings change rebind the listener"
// is one comparison, not a field-by-field review that silently rots.
type sshPolicy struct {
	keepaliveInterval int // seconds, 0 = off
	keepaliveCountMax int // consecutive misses before drop
	maxSessions       int // concurrent direct-tcpip channels, 0 = unlimited
	idleTimeout       int // seconds, 0 = off
	loginGraceTime    int // seconds
	maxStartups       int // concurrent mid-handshake connections (default 100)
	unusedConnTimeout int // seconds a channel-less connection may linger, 0 = off
	banner            string
	bannerEnable      bool
}

// policyFromSettings resolves an sshSettings' listener-affecting fields into the
// snapshot the server enforces. Absent values become their documented defaults;
// negative values are clamped to their off/default reading rather than trusted
// (the validator refuses them, but a settings blob can also arrive by import or
// restore, and a negative that reached enforcement would break the time math).
func policyFromSettings(st *sshSettings) sshPolicy {
	p := sshPolicy{
		keepaliveInterval: st.KeepaliveInterval,
		keepaliveCountMax: st.KeepaliveCountMax,
		maxSessions:       st.MaxSessions,
		idleTimeout:       st.IdleTimeout,
		loginGraceTime:    st.LoginGraceTime,
		maxStartups:       st.MaxStartups,
		unusedConnTimeout: st.UnusedConnTimeout,
		banner:            st.Banner,
		bannerEnable:      st.BannerEnable,
	}
	if p.keepaliveInterval < 0 {
		p.keepaliveInterval = 0
	}
	if p.keepaliveCountMax <= 0 {
		p.keepaliveCountMax = sshDefaultKeepaliveCountMax
	}
	if p.maxSessions < 0 {
		p.maxSessions = 0
	}
	if p.idleTimeout < 0 {
		p.idleTimeout = 0
	}
	if p.loginGraceTime <= 0 {
		p.loginGraceTime = sshDefaultLoginGraceTime
	}
	if p.maxStartups <= 0 {
		p.maxStartups = sshDefaultMaxStartups
	}
	if p.unusedConnTimeout < 0 {
		p.unusedConnTimeout = 0
	}
	return p
}

// bannerText is the banner the listener should serve, and whether one should be
// served at all. The enable switch alone is not enough: an enabled-but-blank
// banner would make x/crypto send an empty SSH_MSG_USERAUTH_BANNER for every
// connection, which serves nobody.
func (p sshPolicy) bannerText() (string, bool) {
	if !p.bannerEnable || strings.TrimSpace(p.banner) == "" {
		return "", false
	}
	return p.banner, true
}

// sshExternalProxy is one alternate endpoint for an account's generated config.
type sshExternalProxy struct {
	Dest   string `json:"dest"`
	Port   int    `json:"port"`
	Remark string `json:"remark"`
}

// sshClient is one SSH account. Identity is the username (ID); the password is the
// credential; Email is the routing/accounting identity (matches client_traffics and
// the user:[email] routing rule). A dedicated minimal struct (like wgcClient) so the
// UI's extra string fields do not break json.Unmarshal.
type sshClient struct {
	ID       string `json:"id"`       // SSH login username
	Password string `json:"password"` // SSH password
	Email    string `json:"email"`    // routing + accounting identity
	Enable   bool   `json:"enable"`
	// This account's own device cap. nil = inherit the inbound's User Limit, and it can
	// only LOWER it (resolveUserLimitOverride). SSH has no address pool, so nothing here
	// can collide; the rule is shared so one number means one thing across the panel.
	UserLimitOverride *int `json:"userLimitOverride"`
}

// BannerData is the per-client information a banner template can carry.
// Values are pre-formatted for the wire: the banner travels before (or during)
// authentication and goes to a human's terminal, not to a parser.
type BannerData struct {
	Email      string // routing + accounting identity
	Used       string // up+down consumed, human size
	Total      string // quota, human size; "unlimited" when 0
	Remaining  string // total-used, human size; "unlimited" when no quota
	ExpiryDate string // "2006-01-02"; "never" when the account has no expiry
	ExpiryIn   string // "12d"; "-" when the account has no expiry
}

// bannerPlaceholders are the template variables RenderBanner substitutes, in
// the order the hint documents them. The braces form is deliberate: plain and
// language-neutral, and ANSI escape sequences the operator adds around them
// pass through verbatim — clients that render colors show colors, the rest
// show plain text.
var bannerPlaceholders = []struct{ token, key string }{
	{"{email}", "Email"},
	{"{used}", "Used"},
	{"{total}", "Total"},
	{"{remaining}", "Remaining"},
	{"{expiryDate}", "ExpiryDate"},
	{"{expiryIn}", "ExpiryIn"},
	{"{now}", "Now"},
}

// renderBanner substitutes the banner template's per-client placeholders with
// the data the provider gathered for the connecting identity. Unknown
// placeholders are left untouched, so an operator's literal braces survive.
func renderBanner(template string, data BannerData) string {
	values := map[string]string{
		"Email":      data.Email,
		"Used":       data.Used,
		"Total":      data.Total,
		"Remaining":  data.Remaining,
		"ExpiryDate": data.ExpiryDate,
		"ExpiryIn":   data.ExpiryIn,
		"Now":        time.Now().Format("2006-01-02 15:04"),
	}
	out := template
	for _, p := range bannerPlaceholders {
		out = strings.ReplaceAll(out, p.token, values[p.key])
	}
	return out
}

// RenderBanner resolves the connecting identity to its accounting row and
// substitutes the template. The username is known during authentication (SSH
// clients send it with the first auth attempt), which is exactly what makes
// per-client banners possible in the pre-auth window. A username that matches
// no account serves the template verbatim rather than a half-empty render.
func (s *SshService) RenderBanner(inboundId int, template, username string) string {
	data, ok := s.bannerDataFor(inboundId, username)
	if !ok {
		return template
	}
	return renderBanner(template, data)
}

// bannerDataFor maps the login username to the client's email and its
// accounting row (the xray counters the SSH relay folds its usage into).
// The template fields come straight from that row so the banner never shows
// data the accounting disagrees with.
func (s *SshService) bannerDataFor(inboundId int, username string) (BannerData, bool) {
	// No database (tests, panel-only builds): the banner renders as the bare
	// template. Same reading getDisabledEmails gives an absent store.
	if vpn.DB() == nil {
		return BannerData{}, false
	}
	inbound, err := s.getInbound(inboundId)
	if err != nil || inbound == nil {
		return BannerData{}, false
	}
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return BannerData{}, false
	}
	email := ""
	for _, c := range settings.Clients {
		if c.ID == username {
			email = c.Email
			break
		}
	}
	if email == "" {
		return BannerData{}, false
	}

	data := BannerData{
		Email:      email,
		Used:       common.FormatTraffic(0),
		Total:      "unlimited",
		Remaining:  "unlimited",
		ExpiryDate: "never",
		ExpiryIn:   "-",
	}
	db := vpn.DB()
	if db == nil {
		return data, true
	}
	var ct xray.ClientTraffic
	if err := db.Where("email = ?", email).First(&ct).Error; err != nil {
		return data, true
	}
	data.Used = common.FormatTraffic(ct.Up + ct.Down)
	if ct.Total > 0 {
		data.Total = common.FormatTraffic(ct.Total)
		if used := ct.Up + ct.Down; used < ct.Total {
			data.Remaining = common.FormatTraffic(ct.Total - used)
		} else {
			data.Remaining = common.FormatTraffic(0)
		}
	}
	if ct.ExpiryTime > 0 {
		expiry := time.UnixMilli(ct.ExpiryTime)
		data.ExpiryDate = expiry.Format("2006-01-02")
		if days := int(math.Ceil(time.Until(expiry).Hours() / 24)); days > 0 {
			data.ExpiryIn = fmt.Sprintf("%dd", days)
		} else {
			data.ExpiryIn = "0d"
		}
	}
	return data, true
}

// GetSshInbounds returns every SSH inbound.
func (s *SshService) GetSshInbounds() ([]*model.Inbound, error) {
	db := vpn.DB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("protocol = ?", defaults.ProtoSSH).Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return inbounds, nil
}

func (s *SshService) parseSettings(inbound *model.Inbound) (*sshSettings, error) {
	settings := &sshSettings{}
	if err := json.Unmarshal([]byte(inbound.Settings), settings); err != nil {
		return nil, err
	}
	return settings, nil
}

// activeClients returns the accounts that are usable (non-empty username, password,
// email, and enabled). The SSH server never authenticates anything else.
func (s *SshService) activeClients(settings *sshSettings) []sshClient {
	out := make([]sshClient, 0, len(settings.Clients))
	for _, c := range settings.Clients {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Password) == "" || strings.TrimSpace(c.Email) == "" {
			continue
		}
		if !c.Enable {
			continue
		}
		out = append(out, c)
	}
	return out
}

// effectiveSshK resolves the inbound User Limit to a device cap. nil -> 1 (legacy
// single device), <=0 -> 0 meaning unlimited, otherwise clamp to 1..64.
func effectiveSshK(u *int) int {
	if u == nil {
		return 1
	}
	if *u <= 0 {
		return 0
	}
	if *u > 64 {
		return 64
	}
	return *u
}

// GetSocksPort is the loopback socks inbound this SSH inbound egresses through,
// following the panel-wide "Xray-side port for inbound N is 12300+N" convention.
func (s *SshService) GetSocksPort(inbound *model.Inbound) int {
	return 12300 + inbound.Id
}

// GetSocksConfig builds the loopback socks inbound the SSH server egresses through.
// It is the mtproto GetSocksConfig with UDP enabled: SSH forwards both TCP (via
// direct-tcpip channels) and UDP (via the in-process udpgw bridge), and the UDP path
// needs the socks inbound to accept UDP ASSOCIATE so Xray routes and accounts UDP
// per client too.
//
// The inbound carries inbound.Tag, so operator per-inbound rules target it. Each
// account rides the socks username: the SSH server presents the authenticated
// account's Email there, Xray copies it to inbound.User.Email, and user:[email] rules
// resolve per client, the same carrier mtproto uses. The password equals the account
// name: this listener is bound to 127.0.0.1 and both ends are generated by this panel,
// so it is an identity assertion between two local processes, not an auth boundary.
func (s *SshService) GetSocksConfig(inbound *model.Inbound) *xray.InboundConfig {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return nil
	}

	type socksAccount struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	accounts := make([]socksAccount, 0, len(settings.Clients))
	seen := map[string]bool{}
	for _, c := range s.activeClients(settings) {
		if seen[c.Email] {
			continue
		}
		seen[c.Email] = true
		accounts = append(accounts, socksAccount{User: c.Email, Pass: c.Email})
	}
	if len(accounts) == 0 {
		// A socks inbound with no accounts would reject every egress. With no usable
		// account there is nothing to route, so inject nothing.
		return nil
	}

	socksSettings, err := json.Marshal(struct {
		Auth     string         `json:"auth"`
		Accounts []socksAccount `json:"accounts"`
		UDP      bool           `json:"udp"`
	}{Auth: "password", Accounts: accounts, UDP: true})
	if err != nil {
		vpnlog.Warning("SSH: socks settings marshal failed:", err)
		return nil
	}
	sniffing := `{"enabled":true,"destOverride":["tls","http","quic"]}`

	return &xray.InboundConfig{
		Listen:   json_util.RawMessage(`"127.0.0.1"`),
		Port:     s.GetSocksPort(inbound),
		Protocol: "socks",
		Settings: json_util.RawMessage(socksSettings),
		Tag:      inbound.Tag,
		Sniffing: json_util.RawMessage(sniffing),
	}
}

// getDisabledEmails returns accounts the panel has switched off (quota hit, expired,
// or disabled in settings). Identical to the other services.
func (s *SshService) getDisabledEmails() map[string]bool {
	disabled := map[string]bool{}
	db := vpn.DB()
	if db == nil {
		return disabled
	}
	var traffics []*xray.ClientTraffic
	if err := db.Model(xray.ClientTraffic{}).Where("enable = ?", false).Find(&traffics).Error; err != nil {
		return disabled
	}
	for _, t := range traffics {
		disabled[t.Email] = true
	}
	return disabled
}

// ReconcileHostKeys mints an ed25519 host key for any inbound that has none and
// persists it. The UI never sets it; a stable host key is what a client pins, so it
// must survive restarts. Merges into the raw settings so unmodeled UI fields survive
// the round-trip (mirrors mtproto ReconcileSecrets / wg-c ReconcileAllKeys).
func (s *SshService) ReconcileHostKeys() error {
	inbounds, err := s.GetSshInbounds()
	if err != nil {
		return err
	}
	db := vpn.DB()
	for _, inbound := range inbounds {
		settings, err := s.parseSettings(inbound)
		if err != nil {
			continue
		}
		if strings.TrimSpace(settings.HostKey) != "" {
			continue
		}
		hk, err := generateSshHostKey()
		if err != nil {
			return err
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(inbound.Settings), &raw); err != nil {
			continue
		}
		raw["hostKey"] = hk
		out, err := json.Marshal(raw)
		if err != nil {
			continue
		}
		inbound.Settings = string(out)
		if db != nil {
			if err := db.Model(model.Inbound{}).Where("id = ?", inbound.Id).
				Update("settings", inbound.Settings).Error; err != nil {
				vpnlog.Warning("SSH: persisting host key failed:", err)
			}
		}
	}
	return nil
}

// generateSshHostKey returns a fresh ed25519 private key in PKCS#8 PEM form.
func generateSshHostKey() (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), nil
}

// InitSsh brings the SSH gateway up at panel start.
func (s *SshService) InitSsh() {
	inbounds, err := s.GetSshInbounds()
	if err != nil || len(inbounds) == 0 {
		return
	}
	if err := s.ReconcileHostKeys(); err != nil {
		vpnlog.Warning("SSH: host key reconcile failed:", err)
	}
	if err := s.RestartServices(); err != nil {
		vpnlog.Warning("SSH: failed to start services:", err)
	}
}

// RestartServices reconciles the running in-process listeners with the enabled
// inbounds: it binds a listener for each enabled inbound and closes any that are no
// longer wanted. Unlike the daemon protocols this is not a process restart, just a
// listener reconcile, so live sessions on unchanged inbounds are preserved.
func (s *SshService) RestartServices() error {
	if err := s.ReconcileHostKeys(); err != nil {
		vpnlog.Warning("SSH: host key reconcile failed:", err)
	}
	inbounds, err := s.GetSshInbounds()
	if err != nil {
		return err
	}
	sshMgr.reconcile(s, inbounds)
	return nil
}

// StopServices closes every SSH listener and drops its sessions.
func (s *SshService) StopServices() error {
	sshMgr.stopAll()
	return nil
}

// SetupRouting is a no-op: SSH is a userspace relay with no tunnel, so there are no
// nftables rules or kernel modules to install. Kept for shape parity with siblings.
func (s *SshService) SetupRouting() error { return nil }

// KillDisabledSessions closes the live sessions of any disabled account and trims
// every account to its User Limit, so a settings change that disables an account or
// lowers K takes effect within a tick even without a reconnect. Called each traffic tick.
func (s *SshService) KillDisabledSessions() {
	sshMgr.enforce(s, s.getDisabledEmails())
}

// DisableClients is the edge-triggered analogue; KillDisabledSessions already derives
// the disabled set from the DB, so this just runs it. Present for shape parity.
func (s *SshService) DisableClients(emails []string) {
	if len(emails) == 0 {
		return
	}
	sshMgr.enforce(s, s.getDisabledEmails())
}

// CollectTraffic returns per-account usage deltas since the last call, read straight
// from the in-process byte counters (atomic read-and-reset). No IP, no nft, no scrape:
// the server counted every byte on io.Copy as it flowed.
func (s *SshService) CollectTraffic() []*xray.ClientTraffic {
	return sshMgr.collect()
}

// Available reports whether SSH can run here. It is in-binary Go, so it is always
// available (no bundled binary, no kernel module, no host dependency).
func (s *SshService) Available() bool { return true }

// AnyRunning reports whether any SSH listener is bound (the "core running" signal).
func (s *SshService) AnyRunning() bool { return sshMgr.anyRunning() }

// lookupAccount finds the account for an SSH login on a given inbound, reading the DB
// live so client add/edit/disable needs no restart. It returns the account and true
// only when the username matches, the password matches, the account is enabled, and it
// is not disabled by quota/expiry.
func (s *SshService) lookupAccount(inboundId int, username, password string) (sshClient, bool) {
	inbound, err := s.getInbound(inboundId)
	if err != nil || inbound == nil || !inbound.Enable {
		return sshClient{}, false
	}
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return sshClient{}, false
	}
	disabled := s.getDisabledEmails()
	for _, c := range s.activeClients(settings) {
		if c.ID != username {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(c.Password), []byte(password)) == 1 && !disabled[c.Email] {
			return c, true
		}
		return sshClient{}, false
	}
	return sshClient{}, false
}

// accountLimit returns the device cap that applies to ONE account on this inbound, plus
// the inbound's normalized strategy.
//
// The cap is the inbound's User Limit K with that account's own override folded in, which
// can only lower it (resolveUserLimitOverride). An account with no override, and every
// account on an inbound where nobody has one, resolves to exactly the inbound's K, so this
// is the previous behaviour with one extra lookup.
//
// The STRATEGY stays the inbound's and has no per-account form, the same asymmetry the IP
// Limit draws: how many devices an account may hold is that account's entitlement, but what
// happens AT the cap is the operator's policy for everyone on the inbound.
//
// An unknown account resolves to the inbound's K rather than to a refusal: this is called
// after the SSH handshake has already authenticated the account, so a miss here means the
// settings blob changed under a live session, not that the caller is unauthorized.
func (s *SshService) accountLimit(inboundId int, email string) (int, string) {
	inbound, err := s.getInbound(inboundId)
	if err != nil || inbound == nil {
		return 1, "reject"
	}
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return 1, "reject"
	}
	k := effectiveSshK(settings.UserLimit)
	key := accounts.AccountKeyOf(email)
	for _, c := range settings.Clients {
		if accounts.AccountKeyOf(c.Email) == key {
			k = vpnrange.ResolveUserLimitOverride(k, c.UserLimitOverride)
			break
		}
	}
	return k, vpnrange.NormUserLimitStrategy(settings.UserLimitStrategy)
}

// SshClientConfig is one rendered client artifact for an account/endpoint.
type SshClientConfig struct {
	Remark  string `json:"remark"`  // endpoint remark (external proxy), empty for the default
	Host    string `json:"host"`    // endpoint host the client dials
	Port    int    `json:"port"`    // endpoint port
	Singbox string `json:"singbox"` // a sing-box "ssh" outbound JSON (Hiddify-consumable)
	Plain   string `json:"plain"`   // plaintext host/port/user/pass block
	Link    string `json:"link"`    // an ssh:// share link (Shadowrocket-importable, QR-friendly)
}

// sshShareLink builds an ssh:// share link that mobile proxy clients (Shadowrocket)
// can import from a QR scan. The scheme is not publicly documented; Shadowrocket's
// family of schemes base64-encodes the userinfo, so we encode "user:password@host:port"
// (standard base64) and append the label as a URL fragment. Kept as a single source of
// truth so the modal QR and the bulk export render the same link. NOTE: verify against a
// live Shadowrocket import; the encoder is trivial to adjust if the field order differs.
func sshShareLink(user, password, host string, port int, label string) string {
	userinfo := fmt.Sprintf("%s:%s@%s:%s", user, password, host, strconv.Itoa(port))
	link := "ssh://" + base64.StdEncoding.EncodeToString([]byte(userinfo))
	if strings.TrimSpace(label) != "" {
		link += "#" + url.QueryEscape(label)
	}
	return link
}

// RenderClientConfigs returns the client artifacts for the account with the given
// email: a sing-box "ssh" outbound JSON plus a plaintext block, one per endpoint
// (each external proxy, else a single default at the panel-access host).
func (s *SshService) RenderClientConfigs(inbound *model.Inbound, email, endpointHost string) ([]SshClientConfig, error) {
	settings, err := s.parseSettings(inbound)
	if err != nil {
		return nil, err
	}

	type endpointTarget struct {
		host   string
		port   int
		remark string
	}
	var targets []endpointTarget
	for _, ep := range settings.ExternalProxy {
		dest := strings.TrimSpace(ep.Dest)
		if dest == "" {
			continue
		}
		port := ep.Port
		if port <= 0 {
			port = inbound.Port
		}
		targets = append(targets, endpointTarget{host: dest, port: port, remark: strings.TrimSpace(ep.Remark)})
	}
	if len(targets) == 0 {
		// Parity with OpenVPN: an explicit non-wildcard Listen address wins over the
		// panel host, so an operator who pins the inbound to a public IP gets it.
		host := endpointHost
		if l := strings.TrimSpace(inbound.Listen); l != "" && l != "0.0.0.0" {
			host = l
		}
		targets = append(targets, endpointTarget{host: host, port: inbound.Port})
	}

	var acct *sshClient
	for i := range settings.Clients {
		if settings.Clients[i].Email == email {
			acct = &settings.Clients[i]
			break
		}
	}
	if acct == nil {
		return nil, fmt.Errorf("account not found for email %q", email)
	}

	var out []SshClientConfig
	for _, t := range targets {
		singbox, err := json.MarshalIndent(map[string]any{
			"type":        "ssh",
			"tag":         "ssh-out",
			"server":      t.host,
			"server_port": t.port,
			"user":        acct.ID,
			"password":    acct.Password,
		}, "", "  ")
		if err != nil {
			continue
		}
		// The UDPGW line is not decoration: clients that tunnel UDP (HTTP Injector,
		// NapsternetV and friends) ask for a udpgw endpoint, and users read its
		// absence as "this server has no UDP support". It does — handleDirectTCPIP
		// terminates the udpgw protocol in-process on this loopback port — so the
		// address to enter is published alongside the credentials.
		plain := fmt.Sprintf("Host: %s\nPort: %d\nUsername: %s\nPassword: %s\nUDPGW: 127.0.0.1:%d\n",
			t.host, t.port, acct.ID, acct.Password, sshUdpgwPort)
		label := t.remark
		if label == "" {
			label = email
		}
		out = append(out, SshClientConfig{
			Remark:  t.remark,
			Host:    t.host,
			Port:    t.port,
			Singbox: string(singbox),
			Plain:   plain,
			Link:    sshShareLink(acct.ID, acct.Password, t.host, t.port, label),
		})
	}
	return out, nil
}

// getInbound is the port of vpn-ui InboundService.GetInbound — the only
// InboundService behaviour this service used (lookupAccount / accountLimit read the
// inbound live so client add/edit/disable needs no restart). Same gorm shape, over
// the injected handle instead of database.GetDB().
func (s *SshService) getInbound(id int) (*model.Inbound, error) {
	db := vpn.DB()
	inbound := &model.Inbound{}
	err := db.Model(model.Inbound{}).First(inbound, id).Error
	if err != nil {
		return nil, err
	}
	return inbound, nil
}
