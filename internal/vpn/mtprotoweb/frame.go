// Package mtprotoweb is the MTProto-WEB protocol backend: Telegram Desktop
// 7.1+'s fourth proxy type, MTProto carried inside an ordinary HTTPS site.
//
// The panel binary itself serves the whole stack (no procmgr child, like the
// in-binary SSH gateway): one HTTP(S) listener per enabled mtproto-web inbound
// hosts
//
//   - the bridge page (the self-contained carrier document the client's
//     WebView loads), gated behind an HMAC capability URL parameter;
//   - the relay API (/api/v1/session, /api/v1/up, /api/v1/down, /api/v1/ws),
//     which multiplexes the client's logical MTProto streams onto plain TCP
//     connections dialed at 127.0.0.1:<backendPort> — the panel's own mtproto
//     (mtg) sidecar listener. The relay is a pure splicer: it never parses
//     MTProto, only the shared frame envelope below.
//
// The wire contract is the "WEB proxy protocol v1" spec; the frame codec's
// validation semantics are a port of RTHeLL/tg-web-proxy internal/frame/frame.go
// (the spec's server codec reference). Everything binary is unsigned and
// big-endian.
package mtprotoweb

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Frame codec constants. HeaderSize/MaxPayload/InitialStreamWindow/DataChunk/
// MaxStreamID/MaxBatchFrames are the reference codec's names and values; the
// rest are the spec's tunables this relay pins.
const (
	// HeaderSize is the fixed frame header: type:u8 | stream_id:u24 | length:u32.
	HeaderSize = 8
	// MaxPayload is the maximum frame payload (1 MiB).
	MaxPayload = 1024 * 1024
	// InitialStreamWindow is the credit each direction of a stream starts with.
	InitialStreamWindow = 4 * 1024 * 1024
	// DataChunk is the largest DATA payload the relay emits (backend reads and
	// client payload stays opaque; chunks above this are split).
	DataChunk = 64 * 1024
	// MaxStreamID is the 24-bit stream id ceiling.
	MaxStreamID = 0xFFFFFF
	// MaxBatchFrames is the most complete frames one carrier body may contain.
	MaxBatchFrames = 4096
	// MaxTombstones is how many recently closed stream ids stay remembered so
	// a well-formed late frame from a close race is ignored, not fatal.
	MaxTombstones = 4096
	// HelloCap is the session-create body cap: a create body is one HELLO
	// frame (9 bytes), so 64 bytes is already generous (spec's own cap).
	HelloCap = 64
	// CarrierBodyTarget is the default carrier body size (spec: 2 MiB); the
	// /up body cap.
	CarrierBodyTarget = 2 * 1024 * 1024
	// WSPayloadCap bounds one WebSocket binary message (a carrier batch) plus
	// slack over the body target.
	WSPayloadCap = CarrierBodyTarget + 64
	// PongPayloadMax bounds the PONG echo token the client may return.
	PongPayloadMax = 64
	// TokenSize is every bearer token's entropy (bootstrap and session alike);
	// canonical unpadded base64url of 32 bytes is exactly 43 characters.
	TokenSize = 32
	// ControlCharge is the conservative per-item cost a queued frame adds to
	// the pending limits, on top of its encoded bytes (spec: 256).
	ControlCharge = 256
)

// Type is one frame type byte.
type Type byte

// The shared frame types. Direction and payload shape are enforced by
// ValidateClientShape on everything the client sends.
const (
	Open    Type = 0x01
	Data    Type = 0x02
	Close   Type = 0x03
	Window  Type = 0x04
	Ping    Type = 0x05
	Pong    Type = 0x06
	Hello   Type = 0x10
	Welcome Type = 0x11
	Bye     Type = 0x1F
)

// Frame is one decoded shared frame. Payload aliases the input buffer.
type Frame struct {
	Type     Type
	StreamID uint32
	Payload  []byte
}

var (
	// ErrIncomplete means the input ended inside a header or a payload.
	ErrIncomplete = errors.New("incomplete frame")
	// ErrPayload means a frame header announced a payload over the limit.
	ErrPayload = errors.New("frame payload exceeds limit")
)

// Encode renders one frame. It panics on a stream id above 24 bits, exactly
// like the reference codec: callers here derive ids from parsed input and are
// bounded before they reach this.
func Encode(t Type, streamID uint32, payload []byte) []byte {
	if streamID > MaxStreamID {
		panic("stream id exceeds 24 bits")
	}
	result := make([]byte, HeaderSize+len(payload))
	result[0] = byte(t)
	result[1] = byte(streamID >> 16)
	result[2] = byte(streamID >> 8)
	result[3] = byte(streamID)
	binary.BigEndian.PutUint32(result[4:8], uint32(len(payload)))
	copy(result[8:], payload)
	return result
}

// AppendFrame appends one encoded frame to dst, for building relay-to-client
// batches without an intermediate slice per frame.
func AppendFrame(dst []byte, t Type, streamID uint32, payload []byte) []byte {
	if streamID > MaxStreamID {
		panic("stream id exceeds 24 bits")
	}
	var header [HeaderSize]byte
	header[0] = byte(t)
	header[1] = byte(streamID >> 16)
	header[2] = byte(streamID >> 8)
	header[3] = byte(streamID)
	binary.BigEndian.PutUint32(header[4:8], uint32(len(payload)))
	dst = append(dst, header[:]...)
	return append(dst, payload...)
}

// ParseAll decodes every complete frame in input. It enforces the batch cap,
// the payload cap and completeness; an input that is not a whole number of
// frames is rejected rather than truncated.
func ParseAll(input []byte, maxPayload int) ([]Frame, error) {
	if maxPayload <= 0 || maxPayload > MaxPayload {
		maxPayload = MaxPayload
	}
	frames := make([]Frame, 0, 4)
	for len(input) != 0 {
		if len(frames) == MaxBatchFrames {
			return nil, errors.New("frame batch contains too many frames")
		}
		if len(input) < HeaderSize {
			return nil, ErrIncomplete
		}
		length := uint64(binary.BigEndian.Uint32(input[4:8]))
		if length > uint64(maxPayload) {
			return nil, ErrPayload
		}
		full := uint64(HeaderSize) + length
		if full > uint64(len(input)) {
			return nil, ErrIncomplete
		}
		streamID := uint32(input[1])<<16 | uint32(input[2])<<8 | uint32(input[3])
		frames = append(frames, Frame{
			Type:     Type(input[0]),
			StreamID: streamID,
			Payload:  input[HeaderSize:int(full)],
		})
		input = input[int(full):]
	}
	if len(frames) == 0 {
		return nil, errors.New("empty frame batch")
	}
	return frames, nil
}

// ParseHello validates a session-create body: exactly one frame, and that
// frame a well-formed HELLO (stream zero, one payload byte, value 0x01).
func ParseHello(input []byte) error {
	frames, err := ParseAll(input, MaxPayload)
	if err != nil {
		return err
	}
	if len(frames) != 1 {
		return errors.New("HELLO must be the only frame")
	}
	value := frames[0]
	if value.Type != Hello || value.StreamID != 0 || len(value.Payload) != 1 || value.Payload[0] != 1 {
		return errors.New("invalid HELLO frame")
	}
	return nil
}

// WindowAmount decodes a WINDOW payload: exactly four bytes, nonzero.
func WindowAmount(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, errors.New("WINDOW payload must be four bytes")
	}
	value := binary.BigEndian.Uint32(payload)
	if value == 0 {
		return 0, errors.New("WINDOW delta must be nonzero")
	}
	return value, nil
}

// WindowPayload renders a WINDOW delta.
func WindowPayload(amount uint32) []byte {
	result := make([]byte, 4)
	binary.BigEndian.PutUint32(result, amount)
	return result
}

// ValidateClientShape enforces the client-to-relay frame grammar: stream zero
// carries only PONG (the relay emits no PING in v1, but a bounded echo token
// is accepted and ignored), every other stream only OPEN/CLOSE (empty), DATA
// (nonempty) and WINDOW (a valid nonzero delta). Relay-only types are invalid
// from the client.
func ValidateClientShape(value Frame) error {
	if value.StreamID == 0 {
		if value.Type != Pong || len(value.Payload) > PongPayloadMax {
			return fmt.Errorf("frame type %#x is invalid on stream zero", value.Type)
		}
		return nil
	}
	switch value.Type {
	case Open, Close:
		if len(value.Payload) != 0 {
			return fmt.Errorf("frame type %#x requires an empty payload", value.Type)
		}
	case Data:
		if len(value.Payload) == 0 {
			return errors.New("DATA payload must be nonempty")
		}
	case Window:
		if _, err := WindowAmount(value.Payload); err != nil {
			return err
		}
	default:
		return fmt.Errorf("frame type %#x is invalid client-to-relay", value.Type)
	}
	return nil
}

// HelloFrame is the exact session-create body the bridge sends.
func HelloFrame() []byte { return Encode(Hello, 0, []byte{0x01}) }

// WelcomeFrame is the exact session-create response body.
func WelcomeFrame() []byte { return Encode(Welcome, 0, nil) }
