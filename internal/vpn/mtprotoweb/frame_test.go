package mtprotoweb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// TestEncodeParseRoundTrip pins the codec's wire shape and the full
// round-trip for every frame type, across the stream-id and payload ranges.
func TestEncodeParseRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		typ     Type
		stream  uint32
		payload []byte
	}{
		{"open", Open, 1, nil},
		{"open-max-id", Open, MaxStreamID, nil},
		{"data", Data, 0xFFFFFF, []byte("hello mtproto")},
		{"data-one-byte", Data, 7, []byte{0x00}},
		{"close", Close, 42, nil},
		{"window", Window, 7, []byte{0, 0, 0x10, 0x00}},
		{"ping", Ping, 0, []byte("echo-token")},
		{"pong", Pong, 0, []byte("echo-token")},
		{"hello", Hello, 0, []byte{0x01}},
		{"welcome", Welcome, 0, nil},
		{"bye", Bye, 0, []byte("reason")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := Encode(tc.typ, tc.stream, tc.payload)
			if got := len(encoded); got != HeaderSize+len(tc.payload) {
				t.Fatalf("encoded length = %d, want %d", got, HeaderSize+len(tc.payload))
			}
			if encoded[0] != byte(tc.typ) {
				t.Fatalf("type byte = %#x, want %#x", encoded[0], tc.typ)
			}
			wantID := uint32(encoded[1])<<16 | uint32(encoded[2])<<8 | uint32(encoded[3])
			if wantID != tc.stream {
				t.Fatalf("stream id = %d, want %d", wantID, tc.stream)
			}
			if got := binary.BigEndian.Uint32(encoded[4:8]); got != uint32(len(tc.payload)) {
				t.Fatalf("length field = %d, want %d", got, len(tc.payload))
			}
			frames, err := ParseAll(encoded, MaxPayload)
			if err != nil {
				t.Fatalf("ParseAll: %v", err)
			}
			if len(frames) != 1 {
				t.Fatalf("decoded %d frames, want 1", len(frames))
			}
			f := frames[0]
			if f.Type != tc.typ || f.StreamID != tc.stream || !bytes.Equal(f.Payload, tc.payload) {
				t.Fatalf("round-trip mismatch: got %+v, want type=%d stream=%d payload=%q",
					f, tc.typ, tc.stream, tc.payload)
			}
		})
	}
}

// TestEncodeRejectsOversizeStreamID pins the 24-bit ceiling.
func TestEncodeRejectsOversizeStreamID(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Encode accepted a stream id above 24 bits")
		}
	}()
	Encode(Data, MaxStreamID+1, []byte("x"))
}

func TestAppendFrameMatchesEncode(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 100)
	viaAppend := AppendFrame(nil, Data, 0x010203, payload)
	viaEncode := Encode(Data, 0x010203, payload)
	if !bytes.Equal(viaAppend, viaEncode) {
		t.Fatal("AppendFrame and Encode disagree")
	}
}

// TestParseAllOversizePayload pins ErrPayload, both for an explicit cap and
// for the codec's own 1 MiB ceiling.
func TestParseAllOversizePayload(t *testing.T) {
	oversize := Encode(Data, 1, make([]byte, MaxPayload+1))
	if _, err := ParseAll(oversize, MaxPayload); !errors.Is(err, ErrPayload) {
		t.Fatalf("err = %v, want ErrPayload", err)
	}
	// A caller cap below the codec maximum is enforced as-is.
	small := Encode(Data, 1, make([]byte, 16))
	if _, err := ParseAll(small, 8); !errors.Is(err, ErrPayload) {
		t.Fatalf("err = %v, want ErrPayload under a tighter cap", err)
	}
	// The same frame passes under its own cap.
	if _, err := ParseAll(small, 16); err != nil {
		t.Fatalf("ParseAll under a matching cap: %v", err)
	}
	// maxPayload <= 0 falls back to the codec maximum.
	if _, err := ParseAll(Encode(Data, 1, make([]byte, MaxPayload)), 0); err != nil {
		t.Fatalf("ParseAll with cap 0: %v", err)
	}
}

func TestParseAllIncomplete(t *testing.T) {
	full := Encode(Data, 1, []byte("payload-bytes"))
	// An empty input is not "incomplete" — it is the empty-batch error pinned
	// by TestParseAllEmptyBatch — so it is deliberately absent here.
	cases := map[string][]byte{
		"short header":   full[:HeaderSize-1],
		"short payload":  full[:HeaderSize+len(full)-HeaderSize-1],
		"truncated body": full[:len(full)-1],
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseAll(input, MaxPayload); !errors.Is(err, ErrIncomplete) {
				t.Fatalf("err = %v, want ErrIncomplete", err)
			}
		})
	}
}

func TestParseAllEmptyBatch(t *testing.T) {
	if _, err := ParseAll(nil, MaxPayload); err == nil {
		t.Fatal("ParseAll accepted an empty batch")
	}
}

// TestParseAllBatchLimit pins the 4096-frame carrier batch cap.
func TestParseAllBatchLimit(t *testing.T) {
	batch := make([]byte, 0, MaxBatchFrames*(HeaderSize+4))
	for i := 0; i < MaxBatchFrames; i++ {
		batch = AppendFrame(batch, Window, uint32(i%MaxStreamID+1), []byte{0, 0, 0, 1})
	}
	frames, err := ParseAll(batch, MaxPayload)
	if err != nil {
		t.Fatalf("ParseAll of a max batch: %v", err)
	}
	if len(frames) != MaxBatchFrames {
		t.Fatalf("decoded %d frames, want %d", len(frames), MaxBatchFrames)
	}
	oneMore := AppendFrame(batch, Window, 1, []byte{0, 0, 0, 1})
	if _, err := ParseAll(oneMore, MaxPayload); err == nil {
		t.Fatal("ParseAll accepted a batch over the frame cap")
	}
}

// TestValidateClientShape pins the client-to-relay grammar.
func TestValidateClientShape(t *testing.T) {
	cases := []struct {
		name    string
		frame   Frame
		wantErr bool
	}{
		{"open empty", Frame{Type: Open, StreamID: 1}, false},
		{"open with payload", Frame{Type: Open, StreamID: 1, Payload: []byte("x")}, true},
		{"close empty", Frame{Type: Close, StreamID: 1}, false},
		{"close with payload", Frame{Type: Close, StreamID: 1, Payload: []byte("x")}, true},
		{"data nonempty", Frame{Type: Data, StreamID: 1, Payload: []byte("x")}, false},
		{"data empty", Frame{Type: Data, StreamID: 1}, true},
		{"window valid", Frame{Type: Window, StreamID: 1, Payload: []byte{0, 0, 0, 1}}, false},
		{"window zero", Frame{Type: Window, StreamID: 1, Payload: []byte{0, 0, 0, 0}}, true},
		{"window short", Frame{Type: Window, StreamID: 1, Payload: []byte{0, 0, 1}}, true},
		{"hello on stream", Frame{Type: Hello, StreamID: 1, Payload: []byte{1}}, true},
		{"welcome client", Frame{Type: Welcome, StreamID: 1}, true},
		{"ping client nonzero", Frame{Type: Ping, StreamID: 1, Payload: []byte("t")}, true},
		{"unknown type", Frame{Type: Type(0x7F), StreamID: 1}, true},
		{"pong stream zero", Frame{Type: Pong, StreamID: 0, Payload: []byte("token")}, false},
		{"pong oversized", Frame{Type: Pong, StreamID: 0, Payload: make([]byte, PongPayloadMax+1)}, true},
		{"ping on stream zero", Frame{Type: Ping, StreamID: 0, Payload: []byte("t")}, true},
		{"open on stream zero", Frame{Type: Open, StreamID: 0}, true},
		{"data on stream zero", Frame{Type: Data, StreamID: 0, Payload: []byte("x")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateClientShape(tc.frame)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateClientShape(%+v) = %v, wantErr %v", tc.frame, err, tc.wantErr)
			}
		})
	}
}

func TestParseHello(t *testing.T) {
	if err := ParseHello(Encode(Hello, 0, []byte{0x01})); err != nil {
		t.Fatalf("valid HELLO rejected: %v", err)
	}
	cases := map[string][]byte{
		"not a single frame":  concatBytes(Encode(Hello, 0, []byte{0x01}), Encode(Welcome, 0, nil)),
		"wrong type":          Encode(Pong, 0, []byte{0x01}),
		"wrong stream":        Encode(Hello, 1, []byte{0x01}),
		"wrong payload value": Encode(Hello, 0, []byte{0x02}),
		"empty payload":       Encode(Hello, 0, nil),
		"long payload":        Encode(Hello, 0, []byte{0x01, 0x01}),
		"not a frame":         {0x00, 0x00, 0x00, 0x00},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ParseHello(body); err == nil {
				t.Fatalf("ParseHello accepted %q", name)
			}
		})
	}
}

func TestWindowAmountAndPayload(t *testing.T) {
	amount, err := WindowAmount(WindowPayload(0x01020304))
	if err != nil || amount != 0x01020304 {
		t.Fatalf("WindowAmount = %d, %v", amount, err)
	}
	if _, err := WindowAmount([]byte{0, 0, 1}); err == nil {
		t.Fatal("WindowAmount accepted a three-byte payload")
	}
	if _, err := WindowAmount(WindowPayload(0)); err == nil {
		t.Fatal("WindowAmount accepted a zero delta")
	}
}

// TestHelloWelcomeFrames pins the two control bodies the spec fixes.
func TestHelloWelcomeFrames(t *testing.T) {
	if err := ParseHello(HelloFrame()); err != nil {
		t.Fatalf("HelloFrame is not a valid HELLO: %v", err)
	}
	welcome := WelcomeFrame()
	if len(welcome) != HeaderSize || welcome[0] != byte(Welcome) {
		t.Fatalf("WelcomeFrame = %v", welcome)
	}
}

func concatBytes(chunks ...[]byte) []byte {
	var out []byte
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}
