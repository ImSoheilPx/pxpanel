package service

import (
	"strings"
	"testing"
)

func TestSanitizeNodeTextStripsControlCharacters(t *testing.T) {
	cases := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"plain value survives", "26.11.9", 64, "26.11.9"},
		{"control characters dropped", "ok\x07\x1b[31mred\x00", 64, "ok[31mred"},
		{"newline and carriage return dropped", "line1\r\nline2", 64, "line1line2"},
		{"tab is a control character", "a\tb", 64, "ab"},
		{"surrounding space trimmed", "  padded \x0b", 64, "padded"},
		{"capped at max bytes", strings.Repeat("x", 100), 64, strings.Repeat("x", 64)},
		{"empty stays empty", "", 64, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeNodeText(tc.in, tc.max); got != tc.want {
				t.Fatalf("sanitizeNodeText(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
		})
	}
}

// A long multi-byte value must be cut on a rune boundary: the stored cell is
// capped in bytes, but a split character would corrupt the tail.
func TestSanitizeNodeTextCutsOnRuneBoundary(t *testing.T) {
	in := strings.Repeat("€", 64) // 3 bytes each
	got := sanitizeNodeText(in, 64)
	if len(got) > 64 {
		t.Fatalf("length = %d, want <= 64", len(got))
	}
	if !strings.HasPrefix(in, got) || len(got)%3 != 0 {
		t.Fatalf("cut is not a whole run of the multi-byte value: %q", got)
	}
}

// A node cannot freeze or garble the Nodes page with control characters in its
// reported status strings: every rendered field is normalized before storage.
func TestSanitizeNodeReportedNormalizesEveryTextField(t *testing.T) {
	p := HeartbeatPatch{
		XrayVersion:        "v26.11.9\x00<script>",
		PanelVersion:       "v1.0.27\r\nInjected-Header: 1",
		XrayState:          "running\x07",
		XrayError:          "boom\x1b[2J",
		LastError:          "HTTP 500: \x00\x1bbad",
		Guid:               "guid\x7f-1",
		UnavailableMetrics: []string{"cpu\x00", "\x1b[31mmem"},
	}
	sanitizeNodeReported(&p)
	for name, got := range map[string]string{
		"XrayVersion":  p.XrayVersion,
		"PanelVersion": p.PanelVersion,
		"XrayState":    p.XrayState,
		"XrayError":    p.XrayError,
		"LastError":    p.LastError,
		"Guid":         p.Guid,
	} {
		for _, r := range got {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("%s still carries control character %q: %q", name, r, got)
			}
		}
	}
	if want := "guid-1"; p.Guid != want {
		t.Fatalf("Guid = %q, want %q", p.Guid, want)
	}
	if len(p.UnavailableMetrics) != 1 || p.UnavailableMetrics[0] != "mem" {
		t.Fatalf("UnavailableMetrics = %q, want [mem] (blanked entries dropped)", p.UnavailableMetrics)
	}
}
