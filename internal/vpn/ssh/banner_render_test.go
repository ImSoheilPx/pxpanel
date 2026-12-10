package ssh

import (
	"strings"
	"testing"
	"time"
)

func TestRenderBannerSubstitutesEveryPlaceholder(t *testing.T) {
	data := BannerData{
		Email:      "client1@example.com",
		Used:       "12.3 GB",
		Total:      "100 GB",
		Remaining:  "87.7 GB",
		ExpiryDate: "2027-01-31",
		ExpiryIn:   "31d",
	}
	got := renderBanner(
		"welcome {email}\nused: {used} of {total}\nremaining: {remaining}\nexpires: {expiryDate} ({expiryIn}) at {now}",
		data)
	if !strings.Contains(got, "welcome client1@example.com") {
		t.Errorf("{email} not substituted: %q", got)
	}
	if !strings.Contains(got, "used: 12.3 GB of 100 GB") {
		t.Errorf("{used}/{total} not substituted: %q", got)
	}
	if !strings.Contains(got, "remaining: 87.7 GB") {
		t.Errorf("{remaining} not substituted: %q", got)
	}
	if !strings.Contains(got, "expires: 2027-01-31 (31d)") {
		t.Errorf("{expiryDate}/{expiryIn} not substituted: %q", got)
	}
	// {now} renders the live server time in the shared YYYY-MM-DD HH:MM shape.
	now := time.Now().Format("2006-01-02 15:04")
	if !strings.Contains(got, now) {
		t.Errorf("{now} not substituted with %q: %q", now, got)
	}
	// No placeholder survives.
	if strings.Contains(got, "{email}") || strings.Contains(got, "{used}") {
		t.Errorf("a placeholder leaked: %q", got)
	}
}

func TestRenderBannerLeavesUnknownPlaceholders(t *testing.T) {
	got := renderBanner("hello {name}", BannerData{Email: "a@b"})
	if got != "hello {name}" {
		t.Errorf("an unknown placeholder was altered: %q", got)
	}
}

// ANSI escape sequences an operator embeds for color-capable clients must pass
// through verbatim — clients that render them show colors, the rest strip them.
func TestRenderBannerKeepsAnsiEscapes(t *testing.T) {
	template := "\x1b[31m{used}\x1b[0m of {total}"
	got := renderBanner(template, BannerData{Used: "1 GB", Total: "10 GB"})
	if got != "\x1b[31m1 GB\x1b[0m of 10 GB" {
		t.Errorf("ANSI sequences were mangled: %q", got)
	}
}

// A client that has no accounting row yet (freshly added) renders with zero
// usage and unlimited totals rather than breaking the render.
func TestRenderBannerZeroData(t *testing.T) {
	got := renderBanner("{used} / {total} / {remaining}", BannerData{
		Used: commonFormatZero(), Total: "unlimited", Remaining: "unlimited",
	})
	if got != "0 B / unlimited / unlimited" {
		t.Errorf("zero-data render off: %q", got)
	}
}

func commonFormatZero() string { return "0 B" }
