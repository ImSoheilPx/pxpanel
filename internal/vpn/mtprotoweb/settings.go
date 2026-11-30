// Inbound settings parsing. The settings JSON the panel stores for an
// mtproto-web inbound is built by the frontend form (see the parent wave's FE
// contract) and parsed here verbatim:
//
//	{"host":"proxy.example.com","port":443,"secretMode":"plain"|"dd",
//	 "secret":"<32-hex plain | dd+32-hex>","carrierMode":"https"|"websocket",
//	 "tlsEnable":bool,"certFile":"","keyFile":"","backendPort":12345,
//	 "maxSessions":256,"maskTitle":"Maintenance"}
//
// Absent keys fall back to the same defaults the form seeds, so an API caller
// who posts a sparse blob still gets a working profile.
package mtprotoweb

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"
)

// Carrier modes. The panel's form offers https and websocket; the spec's
// -lanes variants share the same endpoints and are accepted as-is so a stored
// blob never has to be rewritten.
const (
	CarrierHTTPS     = "https"
	CarrierHTTPSRows = "https-lanes"
	CarrierWebSocket = "websocket"
	CarrierWSRows    = "websocket-lanes"
)

// DefaultMaxSessions is the per-profile session cap when the settings carry
// no usable value (the brief's default).
const DefaultMaxSessions = 4096

// DefaultSessionIdleTimeout is how long a session stays open with no
// authenticated activity. Every bearer request and WebSocket message touches
// it, so this comfortably exceeds the downlink long-poll wait.
const DefaultSessionIdleTimeout = 5 * time.Minute

// Settings is one mtproto-web profile (one inbound).
type Settings struct {
	// Host is the canonical hostname H of the bridge URL. The capability HMAC
	// and the page's CSP both key on it.
	Host string `json:"host"`
	// Port mirrors the inbound's listen port for the tg:// deep link; the
	// listener itself binds inbound.Port. Zero when the form left it unset.
	Port int `json:"port"`
	// SecretMode is "plain" (raw 16-byte secret) or "dd" (random padding):
	// documentation for the stored Secret's shape; the capability derivation
	// uses the hex bytes verbatim either way.
	SecretMode string `json:"secretMode"`
	// Secret is the MTProxy secret as bare hex — 32 characters plain,
	// 64 with the dd prefix. No "ee" FakeTLS marker: the WEB proxy carries
	// plain MTProto and the app applies its own transform.
	Secret string `json:"secret"`
	// CarrierMode selects which carrier the bridge page implements.
	CarrierMode string `json:"carrierMode"`
	// TLSEnable + CertFile/KeyFile terminate TLS on the relay listener itself.
	// False means plain HTTP (the operator fronts with their own TLS).
	TLSEnable bool   `json:"tlsEnable"`
	CertFile  string `json:"certFile"`
	KeyFile   string `json:"keyFile"`
	// BackendPort is the loopback port every OPEN dials: the panel's mtproto
	// (mtg) sidecar listener. 0 = resolve at runtime from the enabled mtproto
	// inbounds.
	BackendPort int `json:"backendPort"`
	// MaxSessions caps live relay sessions per profile. 0 = the default.
	MaxSessions int `json:"maxSessions"`
	// MaskTitle is the <title> on the mask page.
	MaskTitle string `json:"maskTitle"`
}

// ParseSettings decodes one inbound's settings blob. Unknown keys are ignored
// (the blob is the FE's), malformed JSON is an error.
func ParseSettings(inbound *model.Inbound) (*Settings, error) {
	settings := &Settings{}
	if inbound == nil {
		return settings, nil
	}
	trimmed := strings.TrimSpace(inbound.Settings)
	if trimmed == "" || trimmed == "null" {
		return settings, nil
	}
	if err := json.Unmarshal([]byte(trimmed), settings); err != nil {
		return nil, fmt.Errorf("mtproto-web settings: %w", err)
	}
	return settings, nil
}

// EffectiveCarrierMode normalizes the stored carrier mode; anything unknown
// (including an absent key) is the spec's original https mode.
func (s *Settings) EffectiveCarrierMode() string {
	switch strings.TrimSpace(strings.ToLower(s.CarrierMode)) {
	case CarrierHTTPSRows:
		return CarrierHTTPSRows
	case CarrierWebSocket:
		return CarrierWebSocket
	case CarrierWSRows:
		return CarrierWSRows
	default:
		return CarrierHTTPS
	}
}

// MaxSessionsOr returns the effective per-profile session cap.
func (s *Settings) MaxSessionsOr() int {
	if s.MaxSessions > 0 {
		return s.MaxSessions
	}
	return DefaultMaxSessions
}

// EffectiveBackendPort returns the loopback port OPEN dials, resolving the
// runtime default (the panel's mtproto inbound port) when the settings carry
// no override.
func (s *Settings) EffectiveBackendPort() int {
	if s.BackendPort > 0 {
		return s.BackendPort
	}
	return resolveDefaultBackendPort()
}

// resolveDefaultBackendPort reads the panel's own mtproto sidecar port from
// the DB: the lowest-id enabled plain mtproto inbound, falling back to the
// telemt plane. 0 means "none configured" — OPEN will fail closed.
func resolveDefaultBackendPort() int {
	db := vpnDB()
	if db == nil {
		return 0
	}
	for _, protocol := range []model.Protocol{defaults.ProtoMTProto, defaults.ProtoMTProtoC} {
		var rows []struct {
			Port   int
			Enable bool
		}
		if err := db.Model(&model.Inbound{}).
			Select("port", "enable").
			Where("protocol = ? AND node_id IS NULL", string(protocol)).
			Order("id ASC").
			Limit(1).
			Scan(&rows).Error; err != nil || len(rows) == 0 {
			continue
		}
		if rows[0].Enable && rows[0].Port > 0 {
			return rows[0].Port
		}
	}
	return 0
}

// fingerprint is what a listener rebind compares: everything that changes
// what the bound listener serves. maskTitle is deliberately absent — the mask
// page renders per request from the live profile, so retitling it needs no
// rebind.
func (s *Settings) fingerprint(port int, backendPort int) string {
	return strings.Join([]string{
		fmt.Sprint(port),
		s.Host,
		s.SecretMode,
		s.Secret,
		s.EffectiveCarrierMode(),
		fmt.Sprint(s.TLSEnable),
		s.CertFile,
		s.KeyFile,
		fmt.Sprint(backendPort),
		fmt.Sprint(s.MaxSessionsOr()),
	}, "\x1f")
}
