package main

import (
	"strings"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
)

// The interactive base-path flow validates before it shows, so a typo cannot
// reach the confirmation prompt looking normalized.
func TestNormalizeAndValidateBasePath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		want    string
		wantErr string
	}{
		{"bare segment gains both slashes", "abc", "/abc/", ""},
		{"leading slash only gains the trailing one", "/abc", "/abc/", ""},
		{"nested path kept", "/a/b", "/a/b/", ""},
		{"root stays the root", "/", "/", ""},
		{"empty input is the caller's generate-a-random signal", "", "", "empty path segment"},
		{"empty segment", "a//b", "", "empty path segment"},
		{"dot segment", "a/./b", "", `dot segment "." can escape the base path`},
		{"dot-dot segment", "../etc", "", `dot segment ".." can escape the base path`},
		{"trailing dot-dot", "a/..", "", `dot segment ".." can escape the base path`},
		{"space", "a b", "", `character " " is not allowed`},
		{"percent escape", "a%2Fb", "", `character "%" is not allowed`},
		{"query smuggle", "a?x=1", "", `character "?" is not allowed`},
		{"fragment smuggle", "a#b", "", `character "#" is not allowed`},
		{"backslash", `a\b`, "", `character "\\" is not allowed`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAndValidateBasePath(tc.input)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("normalizeAndValidateBasePath(%q) accepted %q, want error %q", tc.input, got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeAndValidateBasePath(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeAndValidateBasePath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// The random suggestion must fit the same shape the flow validates: 18
// characters of the unambiguous alphabet, no slashes needed.
func TestBasePathRandomShape(t *testing.T) {
	const charset = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	for range 8 {
		got := basePathRandom()
		if len(got) != 18 {
			t.Fatalf("basePathRandom() length = %d, want 18", len(got))
		}
		for _, r := range got {
			if !strings.ContainsRune(charset, r) {
				t.Fatalf("basePathRandom() produced %q outside its alphabet", got)
			}
		}
		if _, err := normalizeAndValidateBasePath(got); err != nil {
			t.Fatalf("the generated suggestion %q must pass the flow's own validation: %v", got, err)
		}
	}
}

// Only the TCP-binding transport families can block the panel's web and
// subscription sockets; the UDP namespace (mKCP, QUIC, WireGuard bindings)
// never collides with them, and the mtg sidecar serving MTProto does.
func TestInboundSharesTCPListener(t *testing.T) {
	inbound := func(protocol model.Protocol, network string) *model.Inbound {
		return &model.Inbound{
			Protocol:       protocol,
			StreamSettings: `{"network":"` + network + `"}`,
		}
	}
	if !inboundSharesTCPListener(inbound(model.VLESS, "tcp")) {
		t.Fatal("a tcp VLESS inbound shares the panel's TCP socket")
	}
	if !inboundSharesTCPListener(inbound(model.VLESS, "ws")) {
		t.Fatal("a ws inbound rides TCP and shares the panel's socket")
	}
	if !inboundSharesTCPListener(inbound(model.MTProto, "tcp")) {
		t.Fatal("the mtg sidecar serves its port over TCP")
	}
	if inboundSharesTCPListener(inbound(model.VLESS, "kcp")) {
		t.Fatal("an mKCP inbound binds UDP and cannot block the panel")
	}
	if inboundSharesTCPListener(inbound(model.VLESS, "quic")) {
		t.Fatal("a QUIC inbound binds UDP and cannot block the panel")
	}
	if inboundSharesTCPListener(inbound(model.Hysteria, "")) {
		t.Fatal("hysteria binds UDP and cannot block the panel")
	}
	if inboundSharesTCPListener(inbound(model.TUIC, "")) {
		t.Fatal("tuic binds UDP and cannot block the panel")
	}
	if inboundSharesTCPListener(inbound(model.WireGuard, "")) {
		t.Fatal("a WireGuard inbound binds UDP and cannot block the panel")
	}
	if inboundSharesTCPListener(inbound(model.AmneziaWG, "")) {
		t.Fatal("an AmneziaWG inbound binds UDP and cannot block the panel")
	}
}
