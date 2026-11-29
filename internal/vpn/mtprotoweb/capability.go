// Bridge URL capability derivation and bearer token minting.
//
// The bridge URL is the only thing that selects the carrier document:
//
//	context    = UTF-8("tdesktop-web-proxy-bridge-v1\n" + H)
//	capability = base64url-no-padding(HMAC-SHA256(key=S, message=context))
//	URL        = https://H/?bridge=capability
//
// S is the inbound's MTProto secret decoded from hex KEEPING the leading 0xdd
// when random-padding mode is selected — plain mode is the raw 16 bytes, dd
// mode is dd + 16 bytes. The domain-separation label is frozen v1; its name
// does not restrict the protocol to Telegram Desktop.
package mtprotoweb

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// capabilityContextLabel is the frozen v1 domain-separation prefix of the
// capability HMAC context.
const capabilityContextLabel = "tdesktop-web-proxy-bridge-v1\n"

// tokenEncoding is canonical unpadded base64url: 32 bytes render as exactly
// 43 characters.
var tokenEncoding = base64.RawURLEncoding

// BridgeCapability derives the bridge URL capability for one host and secret
// byte string. The bytes are used verbatim as the HMAC key.
func BridgeCapability(host string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(capabilityContextLabel))
	mac.Write([]byte(host))
	return tokenEncoding.EncodeToString(mac.Sum(nil))
}

// CapabilityFromHex derives the capability from the settings' hex secret. The
// hex string is decoded verbatim — a plain-mode secret is 32 hex characters
// (16 bytes), a dd-mode secret is 64 (dd + 16 bytes), and the dd byte stays
// part of the key.
func CapabilityFromHex(host, secretHex string) (string, error) {
	secret, err := SecretBytesFromHex(secretHex)
	if err != nil {
		return "", err
	}
	return BridgeCapability(host, secret), nil
}

// SecretBytesFromHex decodes the stored secret exactly as the spec reads it:
// hex, nothing stripped. An empty or odd or non-hex string is an error.
func SecretBytesFromHex(secretHex string) ([]byte, error) {
	trimmed := strings.TrimSpace(secretHex)
	if trimmed == "" {
		return nil, fmt.Errorf("mtproto-web secret is empty")
	}
	secret, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("mtproto-web secret must be hex: %v", err)
	}
	return secret, nil
}

// CanonicalTokenShape reports whether s is exactly the canonical token form:
// 43 unpadded base64url characters.
func CanonicalTokenShape(s string) bool {
	if len(s) != tokenEncoding.EncodedLen(TokenSize) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

// newToken mints one bearer token (32 random bytes, canonical base64url).
func newToken() string {
	buf := make([]byte, TokenSize)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing is unrecoverable everywhere else in this panel
		// too; the panel's other generators panic in the same situation.
		panic(fmt.Errorf("mtprotoweb: crypto/rand read failed: %v", err))
	}
	return tokenEncoding.EncodeToString(buf)
}

// tokenEqual compares two tokens in constant time. Both sides are shaped
// first so a malformed input cannot shorten-circuit the comparison.
func tokenEqual(a, b string) bool {
	if !CanonicalTokenShape(a) || !CanonicalTokenShape(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
