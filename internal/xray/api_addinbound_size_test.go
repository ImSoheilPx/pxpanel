package xray

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// oversizedInboundSettings holds enough VLESS clients that the serialized
// AddInbound request passes the core API's 4 MiB read limit (about 46,000
// clients), so AddInbound can only be refused before the handler is removed.
func oversizedInboundSettings() string {
	var b strings.Builder
	b.WriteString(`{"decryption":"none","clients":[`)
	for i := range 50000 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":"%08d-0000-4000-8000-000000000000","email":"user-%05d@oversized","enable":true}`, i, i)
	}
	b.WriteString(`]}`)
	return b.String()
}

func addInboundBody(t *testing.T, tag, settings string) []byte {
	t.Helper()
	return []byte(`{` +
		`"tag":"` + tag + `",` +
		`"listen":"127.0.0.1",` +
		`"port":49341,` +
		`"protocol":"vless",` +
		`"settings":` + settings + `,` +
		`"streamSettings":{"network":"tcp","security":"none"}` +
		`}`)
}

// CheckAddInbound accepts a handler-sized inbound and reports the API message
// limit for one only a restart can load, before a replace removes the old one.
func TestCheckAddInboundReportsTheAPIMessageLimit(t *testing.T) {
	small := addInboundBody(t, "small", `{"decryption":"none","clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"one@small","enable":true}]}`)
	if err := CheckAddInbound(small); err != nil {
		t.Fatalf("CheckAddInbound rejected a handler-sized inbound: %v", err)
	}

	oversized := addInboundBody(t, "oversized", oversizedInboundSettings())
	err := CheckAddInbound(oversized)
	if err == nil {
		t.Fatal("CheckAddInbound accepted an inbound past the core API's 4 MiB request limit")
	}
	if !errors.Is(err, ErrAPIRequestTooLarge) {
		t.Fatalf("the size refusal must wrap ErrAPIRequestTooLarge, got %v", err)
	}
	if !strings.Contains(err.Error(), "oversized") {
		t.Fatalf("the refusal must name the inbound tag, got %v", err)
	}

	// A malformed document fails for its own reason, never the size sentinel.
	if err := CheckAddInbound([]byte(`{"tag":"broken"`)); !errors.Is(err, ErrAPIRequestTooLarge) && err == nil {
		t.Fatalf("a malformed inbound must fail, got nil")
	} else if err != nil && errors.Is(err, ErrAPIRequestTooLarge) {
		t.Fatalf("a malformed inbound must not be reported as oversized: %v", err)
	}
}
