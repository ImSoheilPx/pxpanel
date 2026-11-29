package mtprotoweb

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ---------------------------------------------------------------------------
//  Helpers
// ---------------------------------------------------------------------------

const testSecretHex = "000102030405060708090a0b0c0d0e0f"

func testCapability(t *testing.T) string {
	t.Helper()
	capability, err := CapabilityFromHex("proxy.example.com", testSecretHex)
	if err != nil {
		t.Fatalf("capability: %v", err)
	}
	return capability
}

func testProfile(t *testing.T, backendPort int, carrier string) *profile {
	t.Helper()
	return &profile{
		inboundId:   1,
		port:        0,
		host:        "proxy.example.com",
		capability:  testCapability(t),
		carrierMode: carrier,
		maskTitle:   "Maintenance",
		backendPort: backendPort,
		maxSessions: 4096,
		idleTimeout: time.Minute,
	}
}

func newTestSession(t *testing.T, prof *profile) *Session {
	t.Helper()
	bootstrap := mgr.issueBootstrap("203.0.113.9", prof)
	helloHash := sha256.Sum256(HelloFrame())
	sess, capacity, ok := mgr.createSession(bootstrap, helloHash, prof.carrierMode, "203.0.113.9")
	if capacity || !ok || sess == nil {
		t.Fatalf("session create failed (ok=%v capacity=%v)", ok, capacity)
	}
	return sess
}

// startEchoBackend is the fake mtproto listener: every accepted connection is
// echoed back byte-for-byte. accepted reports each connection the relay
// dialed.
func startEchoBackend(t *testing.T) (port int, accepted chan net.Conn, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo backend listen: %v", err)
	}
	accepted = make(chan net.Conn, 16)
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				close(done)
				return
			}
			select {
			case accepted <- conn:
			default:
			}
			go func(c net.Conn) {
				buf := make([]byte, 64*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							_ = c.Close()
							return
						}
					}
					if rerr != nil {
						_ = c.Close()
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepted, func() {
		_ = ln.Close()
		<-done
	}
}

// startFloodBackend writes total bytes to every accepted connection (blocking
// on socket backpressure — which is exactly what the credit test observes).
func startFloodBackend(t *testing.T, total int) (port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("flood backend listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				chunk := make([]byte, DataChunk)
				for written := 0; written < total; written += len(chunk) {
					n := total - written
					if n > len(chunk) {
						n = len(chunk)
					}
					if _, werr := c.Write(chunk[:n]); werr != nil {
						break
					}
				}
				// Hold the socket open: the flood's tail only exists while the
				// client's credit allows the relay to read it.
				time.Sleep(30 * time.Second)
				_ = c.Close()
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func newRelayServer(t *testing.T, prof *profile) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(&relayHandler{prof: prof})
	t.Cleanup(srv.Close)
	return srv
}

func doRequest(t *testing.T, method, url, bearer string, headers map[string]string, body []byte) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return body
}

func createSession(t *testing.T, url, bootstrap string) (token string, resp *http.Response, body []byte) {
	t.Helper()
	resp = doRequest(t, http.MethodPost, url+"/api/v1/session", bootstrap,
		map[string]string{"Content-Type": "application/octet-stream"}, HelloFrame())
	body = readBody(t, resp)
	return resp.Header.Get("X-Session-Token"), resp, body
}

// pollDownOnce runs one /down poll.
func pollDownOnce(t *testing.T, url, token string, cursor uint64) (status int, cursorOut uint64, body []byte) {
	t.Helper()
	resp := doRequest(t, http.MethodPost, url+"/api/v1/down", token,
		map[string]string{"X-Down-Cursor": strconv.FormatUint(cursor, 10)}, nil)
	body = readBody(t, resp)
	out, err := strconv.ParseUint(resp.Header.Get("X-Down-Cursor"), 10, 64)
	if err != nil {
		t.Fatalf("bad X-Down-Cursor %q: %v", resp.Header.Get("X-Down-Cursor"), err)
	}
	return resp.StatusCode, out, body
}

// collectDown polls until the relay goes quiet, returning every frame
// received (all batches concatenated).
func collectDown(t *testing.T, url, token string, cursor uint64) (frames []Frame, next uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, cursorOut, body := pollDownOnce(t, url, token, cursor)
		if status == http.StatusNoContent {
			return frames, cursorOut
		}
		batch, err := ParseAll(body, MaxPayload)
		if err != nil {
			t.Fatalf("bad down batch: %v", err)
		}
		frames = append(frames, batch...)
		cursor = cursorOut
		if time.Now().After(deadline) {
			t.Fatal("collectDown did not drain")
		}
	}
}

// ---------------------------------------------------------------------------
//  Frame codec / capability suites live in frame_test.go / capability_test.go.
//  This file is the relay end-to-end over httptest.
// ---------------------------------------------------------------------------

// TestBridgeGETRendersPage pins the bridge selection rule and the Hardened
// WebView response profile.
func TestBridgeGETRendersPage(t *testing.T) {
	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	capability := prof.capability

	resp := doRequest(t, http.MethodGet, srv.URL+"/?bridge="+capability, "", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bridge GET status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'none'",
		"connect-src 'self' wss://proxy.example.com",
		"frame-ancestors http://127.0.0.1:*",
		"sandbox allow-same-origin allow-scripts",
		"script-src 'nonce-",
		"style-src 'none'",
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(csp) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if resp.Header.Get("X-Frame-Options") != "" {
		t.Error("X-Frame-Options must not be sent (it breaks the loopback parent boundary)")
	}
	nonceMatch := regexp.MustCompile(`<script nonce="([A-Za-z0-9_-]{43})">`).FindSubmatch(body)
	if nonceMatch == nil {
		t.Fatal("bridge page has no nonce'd script")
	}
	if !bytes.Contains([]byte(csp), nonceMatch[1]) {
		t.Error("the script nonce does not match the CSP nonce")
	}
	bootMatch := regexp.MustCompile(`var BOOTSTRAP = "([A-Za-z0-9_-]{43})";`).FindSubmatch(body)
	if bootMatch == nil {
		t.Fatal("bridge page does not embed a bootstrap token")
	}
	mgr.mu.Lock()
	boot, ok := mgr.bootstraps[string(bootMatch[1])]
	mgr.mu.Unlock()
	if !ok {
		t.Fatal("the embedded bootstrap was not registered")
	}
	if boot.profile != prof {
		t.Error("the bootstrap is bound to the wrong profile")
	}
	if string(bootMatch[1]) == string(nonceMatch[1]) {
		t.Error("bootstrap and nonce must be independent")
	}
}

// TestBridgeGETSelectionRule pins "every other root query returns the normal
// public index" and the 404 shape for everything else.
func TestBridgeGETSelectionRule(t *testing.T) {
	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	capability := prof.capability

	bridgeBody := func() []byte {
		resp := doRequest(t, http.MethodGet, srv.URL+"/?bridge="+capability, "", nil, nil)
		return readBody(t, resp)
	}()
	for _, tc := range []struct {
		name   string
		url    string
		method string
		status int
	}{
		{"root without bridge", "/", http.MethodGet, http.StatusOK},
		{"other query", "/?utm=1", http.MethodGet, http.StatusOK},
		{"short bridge", "/?bridge=abc", http.MethodGet, http.StatusOK},
		{"wrong bridge", "/?bridge=" + newToken(), http.MethodGet, http.StatusOK},
		{"two bridge params", "/?bridge=" + capability + "&bridge=" + capability, http.MethodGet, http.StatusOK},
		{"unknown path", "/nope", http.MethodGet, http.StatusNotFound},
		{"non-get root", "/", http.MethodPost, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := doRequest(t, tc.method, srv.URL+tc.url, "", nil, nil)
			body := readBody(t, resp)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if bytes.Equal(body, bridgeBody) {
				t.Error("masked response rendered the bridge page")
			}
		})
	}
}

// TestSessionCreate pins the bootstrap exchange.
func TestSessionCreate(t *testing.T) {
	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	bootstrap := mgr.issueBootstrap("203.0.113.9", prof)

	token, resp, body := createSession(t, srv.URL, bootstrap)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create status = %d (body %q)", resp.StatusCode, body)
	}
	if !CanonicalTokenShape(token) {
		t.Fatalf("X-Session-Token %q is not canonical", token)
	}
	if got := resp.Header.Get("X-Down-Cursor"); got != "0" {
		t.Errorf("X-Down-Cursor = %q, want 0", got)
	}
	if got := resp.Header.Get("X-Carrier-Mode"); got != CarrierHTTPS {
		t.Errorf("X-Carrier-Mode = %q", got)
	}
	if !bytes.Equal(body, WelcomeFrame()) {
		t.Errorf("create body = %v, want one WELCOME frame", body)
	}
	if mgr.getSession(token) == nil {
		t.Error("the session is not live in the manager")
	}

	// Idempotent retry: the same bootstrap with the byte-identical body
	// returns the same session.
	token2, resp2, body2 := createSession(t, srv.URL, bootstrap)
	if resp2.StatusCode != http.StatusOK || token2 != token || !bytes.Equal(body2, WelcomeFrame()) {
		t.Fatalf("idempotent retry mismatched: %d %q", resp2.StatusCode, token2)
	}
}

// TestSessionCreateRejects pins the reject-before-body rule: every
// non-authenticating create looks exactly like an unknown static path.
func TestSessionCreateRejects(t *testing.T) {
	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	unknownShape := readBody(t, doRequest(t, http.MethodGet, srv.URL+"/nope", "", nil, nil))

	bootstrap := mgr.issueBootstrap("203.0.113.9", prof)
	notHello := Encode(Data, 1, []byte("junk"))
	tooBig := make([]byte, HelloCap+1)

	cases := []struct {
		name    string
		bearer  string
		headers map[string]string
		body    []byte
	}{
		{"unknown bearer", newToken(), map[string]string{"Content-Type": "application/octet-stream"}, HelloFrame()},
		{"no bearer", "", map[string]string{"Content-Type": "application/octet-stream"}, HelloFrame()},
		{"cookie-bearing", bootstrap, map[string]string{"Content-Type": "application/octet-stream", "Cookie": "session=x"}, HelloFrame()},
		{"wrong content type", bootstrap, map[string]string{"Content-Type": "application/json"}, HelloFrame()},
		{"body is not HELLO", bootstrap, map[string]string{"Content-Type": "application/octet-stream"}, notHello},
		{"body over the HELLO cap", bootstrap, map[string]string{"Content-Type": "application/octet-stream"}, tooBig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doRequest(t, http.MethodPost, srv.URL+"/api/v1/session", tc.bearer, tc.headers, tc.body)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", resp.StatusCode)
			}
			if !bytes.Equal(body, unknownShape) {
				t.Error("the rejection is not the unknown-static-path shape")
			}
			// A valid bootstrap on a rejected path stays usable.
			if tc.bearer == bootstrap {
				mgr.mu.Lock()
				_, alive := mgr.bootstraps[bootstrap]
				mgr.mu.Unlock()
				if !alive {
					t.Error("the rejected request consumed the bootstrap")
				}
			}
		})
	}
}

// TestHttpsCarrierEndToEnd walks the whole serialized-HTTPS carrier against a
// fake echo backend: OPEN dials, DATA flows both ways, the cursor replays,
// CLOSE aborts, and the uplink sequencing is idempotent.
func TestHttpsCarrierEndToEnd(t *testing.T) {
	oldWait := downPollWaitDuration
	downPollWaitDuration = 100 * time.Millisecond
	defer func() { downPollWaitDuration = oldWait }()

	backendPort, accepted, stopBackend := startEchoBackend(t)
	defer stopBackend()

	prof := testProfile(t, backendPort, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	bootstrap := mgr.issueBootstrap("203.0.113.9", prof)
	token, _, _ := createSession(t, srv.URL, bootstrap)

	// seq 1: OPEN dials the backend.
	openBatch := Encode(Open, 1, nil)
	resp := doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "1"}, openBatch)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPEN up status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Up-Ack"); got != "1" {
		t.Fatalf("X-Up-Ack = %q, want 1", got)
	}
	select {
	case backend := <-accepted:
		_ = backend
	case <-time.After(3 * time.Second):
		t.Fatal("OPEN never dialed the backend")
	}

	// seq 2: DATA reaches the backend and the echo comes back.
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "2"},
		Encode(Data, 1, []byte("hello")))
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DATA up status = %d", resp.StatusCode)
	}

	// The relay's WINDOW grant (bytes reached the backend socket) and the
	// echoed DATA land in one batch; the first poll delivers it.
	var batchBytes []byte
	var batchCursor uint64
	var gotWindow, gotData bool
	deadline := time.Now().Add(3 * time.Second)
	cursor := uint64(0)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("relay frames never arrived (window=%v data=%v)", gotWindow, gotData)
		}
		status, cursorOut, body := pollDownOnce(t, srv.URL, token, cursor)
		if status != http.StatusOK {
			continue
		}
		batchBytes, batchCursor = body, cursorOut
		for _, f := range parseBatch(t, body) {
			switch f.Type {
			case Window:
				if f.StreamID == 1 && WindowPayloadAmount(t, f.Payload) == 5 {
					gotWindow = true
				}
			case Data:
				if f.StreamID == 1 && bytes.Equal(f.Payload, []byte("hello")) {
					gotData = true
				}
			}
		}
		if gotWindow && gotData {
			break
		}
		cursor = cursorOut
	}

	// Repeating the old cursor replays the unacknowledged batch byte-for-byte
	// (the batch stays held until a cursor at or past it acknowledges it).
	status1, cursor1, replay1 := pollDownOnce(t, srv.URL, token, 0)
	if status1 != http.StatusOK || cursor1 != batchCursor {
		t.Fatalf("replay poll = %d cursor %d (want 200 at %d)", status1, cursor1, batchCursor)
	}
	if !bytes.Equal(replay1, batchBytes) {
		t.Fatal("the replayed batch differs byte-for-byte")
	}
	// Acknowledging the cursor empties the next poll.
	status3, cursor3, _ := pollDownOnce(t, srv.URL, token, cursor1)
	if status3 != http.StatusNoContent || cursor3 != cursor1 {
		t.Fatalf("ack poll = %d cursor %d (want 204 at %d)", status3, cursor3, cursor1)
	}

	// seq 3: CLOSE aborts the stream — the backend socket closes.
	closeBatch := Encode(Close, 1, nil)
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "3"}, closeBatch)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("CLOSE up status = %d", resp.StatusCode)
	}
	mgr.mu.Lock()
	sess := mgr.sessions[token]
	mgr.mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for {
		sess.mu.Lock()
		live := len(sess.streams)
		sess.mu.Unlock()
		if live == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CLOSE did not abort the stream")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The byte-identical retry of the committed sequence replays the ack.
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "3"}, closeBatch)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("byte-identical retry status = %d", resp.StatusCode)
	}
	// A stale sequence with a different body never authenticates.
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "2"},
		Encode(Data, 1, []byte("different")))
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("stale retry status = %d, want 404", resp.StatusCode)
	}

	// DELETE closes the session; the bearer stops authenticating.
	resp = doRequest(t, http.MethodDelete, srv.URL+"/api/v1/session", token, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d", resp.StatusCode)
	}
	// The idempotency window is the session's life: with the session gone the
	// bearer no longer authenticates, so a repeat DELETE is the ordinary
	// unknown-static-path shape.
	unknownShape := readBody(t, doRequest(t, http.MethodGet, srv.URL+"/nope", "", nil, nil))
	resp = doRequest(t, http.MethodDelete, srv.URL+"/api/v1/session", token, nil, nil)
	secondBody := readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound || !bytes.Equal(secondBody, unknownShape) {
		t.Fatalf("second DELETE = %d (want the 404 shape after the session died)", resp.StatusCode)
	}
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "4"},
		Encode(Data, 1, []byte("x")))
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("post-delete up status = %d, want 404", resp.StatusCode)
	}
}

// WindowPayloadAmount is a test-shaped wrapper around WindowAmount.
func WindowPayloadAmount(t *testing.T, payload []byte) uint32 {
	t.Helper()
	amount, err := WindowAmount(payload)
	if err != nil {
		t.Fatalf("bad WINDOW payload: %v", err)
	}
	return amount
}

// parseBatch decodes one delivered batch or fails the test.
func parseBatch(t *testing.T, body []byte) []Frame {
	t.Helper()
	frames, err := ParseAll(body, MaxPayload)
	if err != nil {
		t.Fatalf("bad down batch: %v", err)
	}
	return frames
}

// TestUpQueueBudget503 pins the 503+Retry-After rule with the sequence left
// uncommitted and the frames unapplied.
func TestUpQueueBudget503(t *testing.T) {
	oldWait := downPollWaitDuration
	downPollWaitDuration = 100 * time.Millisecond
	defer func() { downPollWaitDuration = oldWait }()

	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	sess := newTestSession(t, prof)

	// Fill the uplink budget, then offer a batch whose DATA cannot fit.
	sess.mu.Lock()
	sess.upPendingBytes = uplinkQueueBudget
	sess.mu.Unlock()

	batch := Encode(Data, 1, []byte("x"))
	resp := doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", sess.token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "1"}, batch)
	readBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1", got)
	}
	// The sequence stayed uncommitted and no frame from the batch applied.
	sess.mu.Lock()
	seq := sess.upSeq
	live := len(sess.streams)
	sess.upPendingBytes = 0
	sess.mu.Unlock()
	if seq != 0 || live != 0 {
		t.Fatalf("the refused batch was applied (seq=%d streams=%d)", seq, live)
	}
	// The byte-identical creation request now fits and commits.
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", sess.token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "1"}, batch)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("retry after freeing budget status = %d", resp.StatusCode)
	}
}

// TestWindowCreditEnforcement pins the backpressure contract: backend reads
// stop at zero client credit, and a WINDOW returns exactly that much flow.
func TestWindowCreditEnforcement(t *testing.T) {
	oldWait := downPollWaitDuration
	downPollWaitDuration = 100 * time.Millisecond
	defer func() { downPollWaitDuration = oldWait }()

	const floodTotal = InitialStreamWindow + 2*1024*1024
	backendPort, stopBackend := startFloodBackend(t, floodTotal)
	defer stopBackend()

	prof := testProfile(t, backendPort, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	sess := newTestSession(t, prof)

	resp := doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", sess.token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "1"},
		Encode(Open, 1, nil))
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPEN up status = %d", resp.StatusCode)
	}

	// Without any WINDOW from the client, the relay delivers exactly the
	// initial credit and then stops.
	countData := func(frames []Frame) int {
		total := 0
		for _, f := range frames {
			if f.Type == Data && f.StreamID == 1 {
				total += len(f.Payload)
			}
		}
		return total
	}
	var delivered int
	deadline := time.Now().Add(10 * time.Second)
	for {
		frames, _ := collectDown(t, srv.URL, sess.token, 0)
		delivered += countData(frames)
		if delivered >= InitialStreamWindow {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d initial-credit bytes were delivered", delivered, InitialStreamWindow)
		}
	}
	if delivered != InitialStreamWindow {
		t.Fatalf("delivered %d bytes, want exactly the initial credit %d", delivered, InitialStreamWindow)
	}
	// The stream is still live (reads paused, nothing aborted).
	sess.mu.Lock()
	live := len(sess.streams)
	sess.mu.Unlock()
	if live != 1 {
		t.Fatalf("live streams = %d, want 1 (the credit pause must not abort)", live)
	}

	// A WINDOW of 2 MiB releases exactly 2 MiB more.
	grant := uint32(2 * 1024 * 1024)
	resp = doRequest(t, http.MethodPost, srv.URL+"/api/v1/up", sess.token,
		map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "2"},
		Encode(Window, 1, WindowPayload(grant)))
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("WINDOW up status = %d", resp.StatusCode)
	}
	var after int
	deadline = time.Now().Add(10 * time.Second)
	for {
		frames, _ := collectDown(t, srv.URL, sess.token, 0)
		after += countData(frames)
		if after >= int(grant) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d granted bytes were delivered", after, grant)
		}
	}
	if after != int(grant) {
		t.Fatalf("delivered %d bytes after the WINDOW, want exactly %d", after, grant)
	}
}

// TestWrongBearerIsStaticShape pins the uniform rejection for the API plane.
func TestWrongBearerIsStaticShape(t *testing.T) {
	oldWait := downPollWaitDuration
	downPollWaitDuration = 100 * time.Millisecond
	defer func() { downPollWaitDuration = oldWait }()

	prof := testProfile(t, 0, CarrierHTTPS)
	srv := newRelayServer(t, prof)
	unknownShape := readBody(t, doRequest(t, http.MethodGet, srv.URL+"/whatever", "", nil, nil))

	cases := []struct {
		name    string
		method  string
		path    string
		headers map[string]string
	}{
		{"up", http.MethodPost, "/api/v1/up", map[string]string{"Content-Type": "application/octet-stream", "X-Up-Seq": "1"}},
		{"down", http.MethodPost, "/api/v1/down", map[string]string{"X-Down-Cursor": "0"}},
		{"delete", http.MethodDelete, "/api/v1/session", nil},
		{"unknown api path", http.MethodPost, "/api/v1/nope", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doRequest(t, tc.method, srv.URL+tc.path, newToken(), tc.headers, nil)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", resp.StatusCode)
			}
			if !bytes.Equal(body, unknownShape) {
				t.Error("the rejection is not the unknown-static-path shape")
			}
		})
	}
}

// TestWebSocketCarrierSmoke pins the multiplexed carrier: subprotocol echo,
// binary frame batches in both directions, and the reject rules.
func TestWebSocketCarrierSmoke(t *testing.T) {
	backendPort, accepted, stopBackend := startEchoBackend(t)
	defer stopBackend()

	prof := testProfile(t, backendPort, CarrierWebSocket)
	srv := newRelayServer(t, prof)
	bootstrap := mgr.issueBootstrap("203.0.113.9", prof)
	token, resp, _ := createSession(t, srv.URL, bootstrap)
	if resp.Header.Get("X-Carrier-Mode") != CarrierWebSocket {
		t.Fatalf("X-Carrier-Mode = %q", resp.Header.Get("X-Carrier-Mode"))
	}

	wsURL := "ws://" + srv.Listener.Addr().String() + "/api/v1/ws"
	dialer := websocket.Dialer{Subprotocols: []string{wsSubprotocolPrefix + token}, HandshakeTimeout: 3 * time.Second}
	conn, wsResp, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close()
	if got := wsResp.Header.Get("Sec-WebSocket-Protocol"); got != wsSubprotocolPrefix+token {
		t.Errorf("echoed subprotocol = %q, want %q", got, wsSubprotocolPrefix+token)
	}

	// OPEN then DATA: the relay dials the backend and echoes through it.
	if err := conn.WriteMessage(websocket.BinaryMessage, Encode(Open, 1, nil)); err != nil {
		t.Fatalf("ws OPEN: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("ws OPEN never dialed the backend")
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, Encode(Data, 1, []byte("hi"))); err != nil {
		t.Fatalf("ws DATA: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var sawData, sawWindow bool
	for !sawData || !sawWindow {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ws read: %v (data=%v window=%v)", err, sawData, sawWindow)
		}
		if msgType != websocket.BinaryMessage {
			t.Fatalf("ws relay sent a %v message", msgType)
		}
		frames, perr := ParseAll(data, MaxPayload)
		if perr != nil {
			t.Fatalf("bad ws batch: %v", perr)
		}
		for _, f := range frames {
			if f.Type == Data && f.StreamID == 1 && bytes.Equal(f.Payload, []byte("hi")) {
				sawData = true
			}
			if f.Type == Window && f.StreamID == 1 && WindowPayloadAmount(t, f.Payload) == 2 {
				sawWindow = true
			}
		}
	}

	// A text message is rejected: the socket closes and the session dies.
	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatalf("ws text write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			break
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if mgr.getSession(token) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ws loss did not close the session")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An incorrect subprotocol never upgrades.
	badDialer := websocket.Dialer{Subprotocols: []string{wsSubprotocolPrefix + newToken()}, HandshakeTimeout: 3 * time.Second}
	if _, _, err := badDialer.Dial(wsURL, nil); err == nil {
		t.Fatal("an unknown session token upgraded the socket")
	}
}
