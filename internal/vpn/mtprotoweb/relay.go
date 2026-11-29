// The relay HTTP surface: the bridge/mask pages, the serialized-HTTPS carrier
// endpoints and the multiplexed WebSocket carrier.
//
// Authentication model (from the spec): every request that does not
// authenticate — unknown bearer, wrong method, malformed headers, a
// cookie-bearing HTTP API request — is answered BEFORE the request body is
// touched, with the exact response an unknown static path receives, and any
// body a client sent is read (or discarded) under a bounded deadline. The
// WebSocket upgrade is exempt from the cookie rule because a browser's
// WebSocket constructor cannot omit cookies the site may have set.
package mtprotoweb

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// wsSubprotocolPrefix is the multiplexed WebSocket carrier's subprotocol
// scheme: "tproxy-v1.<session-token>".
const wsSubprotocolPrefix = "tproxy-v1."

// rejectDrainLimit bounds how much of a rejected request's body is drained.
const rejectDrainLimit = 64 * 1024

// rejectDrainDeadline bounds how long the drain may take.
const rejectDrainDeadline = 2 * time.Second

// relayHandler serves one bound inbound's profile.
type relayHandler struct {
	prof *profile
}

// relayHeaders are the security headers both pages carry (the spec's Hardened
// WebView response profile; no X-Frame-Options/COOP/COEP on purpose — those
// would break the loopback parent boundary).
func relayHeaders(w http.ResponseWriter, nonce string, host string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-DNS-Prefetch-Control", "off")
	w.Header().Set("Permissions-Policy", permissionsPolicy)
	w.Header().Set("Content-Security-Policy", bridgeCSP(nonce, host))
}

// ServeHTTP routes one request.
func (h *relayHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	// The WebSocket carrier is a GET upgrade; it is exempt from the
	// cookie-bearing rejection (see the package comment).
	if isWebSocketUpgrade(r) {
		h.handleWS(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/v1/") {
		// HTTP API: no cookies, ever. Rejected before the body is touched.
		if r.Header.Get("Cookie") != "" {
			h.rejectBeforeBody(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && path == "/api/v1/session":
			h.handleSession(w, r)
		case r.Method == http.MethodPost && path == "/api/v1/up":
			h.handleUp(w, r)
		case r.Method == http.MethodPost && path == "/api/v1/down":
			h.handleDown(w, r)
		case r.Method == http.MethodDelete && path == "/api/v1/session":
			h.handleDelete(w, r)
		default:
			h.rejectBeforeBody(w, r)
		}
		return
	}
	h.serveStatic(w, r)
}

// ----------------------------------------------------------------------- //
//  Static plane: bridge page + mask
// ----------------------------------------------------------------------- //

// serveStatic answers the public plane: only an exact GET / with exactly one
// canonical 43-character bridge parameter whose value matches the derived
// capability selects the bridge document; every other root query returns the
// normal public index (the mask page); anything else is the 404 shape.
func (h *relayHandler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		h.writeMask(w, http.StatusNotFound)
		return
	}
	if h.serveBridge(w, r) {
		return
	}
	h.writeMask(w, http.StatusOK)
}

// serveBridge checks the capability parameter and renders the carrier
// document. Returns false when the request did not select the bridge.
func (h *relayHandler) serveBridge(w http.ResponseWriter, r *http.Request) bool {
	values := r.URL.Query()["bridge"]
	if len(values) != 1 {
		return false
	}
	// Exactly one canonical parameter, compared in constant time.
	candidate := values[0]
	if !CanonicalTokenShape(candidate) || !tokenEqual(candidate, h.prof.capability) {
		return false
	}
	nonce := newToken()
	bootstrap := mgr.issueBootstrap(clientIP(r), h.prof)
	relayHeaders(w, nonce, h.prof.host)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(bridgePage(bridgeParams{
		nonce:     nonce,
		host:      h.prof.host,
		bootstrap: bootstrap,
		carrier:   h.prof.carrierMode,
		tls:       h.prof.tlsEnable,
	})))
	return true
}

// writeMask renders the operator mask page (the site's ordinary response
// shape) with the given status.
func (h *relayHandler) writeMask(w http.ResponseWriter, status int) {
	relayHeaders(w, "", h.prof.host)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(maskPage(h.prof.maskTitle)))
}

// rejectBeforeBody answers "the exact response an unknown static path
// receives" and then drains the request body under a bounded deadline.
func (h *relayHandler) rejectBeforeBody(w http.ResponseWriter, r *http.Request) {
	h.writeMask(w, http.StatusNotFound)
	drainRequestBody(r)
}

// drainRequestBody reads and discards whatever the client already sent,
// bounded in both size and time.
func drainRequestBody(r *http.Request) {
	done := make(chan struct{})
	go func() {
		limited := io.LimitReader(r.Body, rejectDrainLimit)
		_, _ = io.Copy(io.Discard, limited)
		close(done)
	}()
	timer := time.NewTimer(rejectDrainDeadline)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// ----------------------------------------------------------------------- //
//  Authentication
// ----------------------------------------------------------------------- //

// bearerToken extracts the Authorization: Bearer token, or "".
func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if header == "" {
		return ""
	}
	scheme, token, _ := strings.Cut(header, " ")
	if !strings.EqualFold(strings.TrimSpace(scheme), "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// clientIP strips the port from RemoteAddr.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// requireSession authenticates a session bearer. False means the caller must
// answer the unknown-static-path shape (and drain).
func (h *relayHandler) requireSession(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	token := bearerToken(r)
	if !CanonicalTokenShape(token) {
		h.rejectBeforeBody(w, r)
		return nil, false
	}
	sess := mgr.getSession(token)
	if sess == nil {
		h.rejectBeforeBody(w, r)
		return nil, false
	}
	return sess, true
}

// requireContentType enforces the binary-body content type before the body
// is read.
func (h *relayHandler) requireContentType(w http.ResponseWriter, r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Content-Type"), "application/octet-stream") {
		h.rejectBeforeBody(w, r)
		return false
	}
	return true
}

// readBodyCapped reads the request body with a hard cap. over=true means the
// client sent past the cap.
func readBodyCapped(w http.ResponseWriter, r *http.Request, capBytes int64) (body []byte, over bool, err error) {
	limited := http.MaxBytesReader(w, r.Body, capBytes)
	body, err = io.ReadAll(limited)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, true, nil
		}
		return nil, false, err
	}
	if int64(len(body)) > capBytes {
		return nil, true, nil
	}
	return body, false, nil
}

// ----------------------------------------------------------------------- //
//  POST /api/v1/session
// ----------------------------------------------------------------------- //

// handleSession exchanges a two-minute bootstrap for a session, atomically
// and idempotently. Every refusal happens before the body is read.
func (h *relayHandler) handleSession(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if !CanonicalTokenShape(token) {
		h.rejectBeforeBody(w, r)
		return
	}
	if !h.requireContentType(w, r) {
		return
	}
	body, over, err := readBodyCapped(w, r, HelloCap+1)
	if err != nil || over || int64(len(body)) > HelloCap {
		h.writeMask(w, http.StatusNotFound)
		return
	}
	if ParseHello(body) != nil {
		// A create body is a single HELLO frame; anything else does not
		// authenticate.
		h.writeMask(w, http.StatusNotFound)
		return
	}
	helloHash := sha256.Sum256(body)
	sess, capacity, ok := mgr.createSession(token, helloHash, h.prof.carrierMode, clientIP(r))
	switch {
	case ok:
		sess.touch()
		w.Header().Set("X-Session-Token", sess.token)
		w.Header().Set("X-Down-Cursor", "0")
		w.Header().Set("X-Carrier-Mode", sess.carrier)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(WelcomeFrame())
	case capacity:
		// The bootstrap remains unconsumed so the byte-identical creation
		// request can retry.
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		h.writeMask(w, http.StatusNotFound)
	}
}

// ----------------------------------------------------------------------- //
//  POST /api/v1/up
// ----------------------------------------------------------------------- //

// parseSeqHeader parses X-Up-Seq / X-Down-Cursor: canonical decimal, no sign,
// no spaces.
func parseSeqHeader(value string) (uint64, bool) {
	if value == "" {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	seq, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

// handleUp applies one serialized uplink batch: the next sequence, or a
// byte-identical retry of the last committed one.
func (h *relayHandler) handleUp(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	seq, valid := parseSeqHeader(r.Header.Get("X-Up-Seq"))
	if !valid || seq == 0 {
		h.rejectBeforeBody(w, r)
		return
	}
	if !h.requireContentType(w, r) {
		return
	}
	body, over, err := readBodyCapped(w, r, CarrierBodyTarget)
	if err != nil || over {
		h.writeMask(w, http.StatusNotFound)
		return
	}
	sess.touch()

	sess.mu.Lock()
	switch {
	case seq == sess.upSeq && bytes.Equal(body, sess.upBody):
		// Byte-identical retry of the last committed sequence.
		sess.mu.Unlock()
		w.Header().Set("X-Up-Ack", strconv.FormatUint(seq, 10))
		w.WriteHeader(http.StatusNoContent)
		return
	case seq != sess.upSeq+1:
		// A gap or a stale non-identical retry never authenticates.
		sess.mu.Unlock()
		h.writeMask(w, http.StatusNotFound)
		return
	}
	frames, perr := ParseAll(body, MaxPayload)
	if perr != nil {
		sess.mu.Unlock()
		h.writeMask(w, http.StatusNotFound)
		return
	}
	for _, f := range frames {
		if verr := ValidateClientShape(f); verr != nil {
			sess.mu.Unlock()
			h.writeMask(w, http.StatusNotFound)
			return
		}
	}
	batchData := 0
	for _, f := range frames {
		if f.Type == Data {
			batchData += len(f.Payload)
		}
	}
	if !sess.uplinkAdmissible(batchData) {
		// The batch cannot fit the DATA queue budget: the sequence remains
		// uncommitted and no frame from the batch is applied.
		sess.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	sess.commitUp(seq, body, frames)
	sess.mu.Unlock()

	w.Header().Set("X-Up-Ack", strconv.FormatUint(seq, 10))
	w.WriteHeader(http.StatusNoContent)
}

// ----------------------------------------------------------------------- //
//  POST /api/v1/down
// ----------------------------------------------------------------------- //

// handleDown runs one newest-poll-wins downlink poll.
func (h *relayHandler) handleDown(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	cursor, valid := parseSeqHeader(r.Header.Get("X-Down-Cursor"))
	if !valid {
		h.rejectBeforeBody(w, r)
		return
	}
	drainRequestBody(r)
	poll := sess.pollDown(cursor)
	w.Header().Set("X-Down-Cursor", strconv.FormatUint(poll.cursor, 10))
	if poll.status == http.StatusNoContent {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(poll.body)
}

// ----------------------------------------------------------------------- //
//  DELETE /api/v1/session
// ----------------------------------------------------------------------- //

// handleDelete closes the authenticated session; idempotent.
func (h *relayHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	drainRequestBody(r)
	mgr.deleteSession(sess)
	w.WriteHeader(http.StatusNoContent)
}

// ----------------------------------------------------------------------- //
//  GET /api/v1/ws — the multiplexed WebSocket carrier
// ----------------------------------------------------------------------- //

// isWebSocketUpgrade reports an HTTP/1.1 WebSocket upgrade request.
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.Contains(strings.ToLower(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// wsSessionFromSubprotocol extracts the session for "tproxy-v1.<token>".
func (h *relayHandler) wsSessionFromSubprotocol(r *http.Request) (*Session, string, bool) {
	for _, offered := range websocket.Subprotocols(r) {
		rest, found := strings.CutPrefix(offered, wsSubprotocolPrefix)
		if !found || !CanonicalTokenShape(rest) {
			continue
		}
		if sess := mgr.getSession(rest); sess != nil {
			return sess, offered, true
		}
		// A well-shaped but unknown token must not fall through to another
		// offered protocol: the carrier has exactly one session.
		return nil, "", false
	}
	return nil, "", false
}

// handleWS upgrades the carrier socket. A socket loss closes the relay
// session and every logical stream; text messages, oversized messages,
// malformed batches and an incorrect subprotocol are rejected.
func (h *relayHandler) handleWS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/ws" || r.Method != http.MethodGet {
		h.rejectBeforeBody(w, r)
		return
	}
	sess, subprotocol, ok := h.wsSessionFromSubprotocol(r)
	if !ok {
		h.rejectBeforeBody(w, r)
		return
	}
	upgrader := &websocket.Upgrader{
		Subprotocols: []string{subprotocol},
		// The relay does not authenticate the Origin header (native WebViews
		// may omit it; non-browser clients can spoof it): authentication is
		// the unguessable session bearer.
		CheckOrigin: func(*http.Request) bool { return true },
		// A failed upgrade is the site's ordinary response shape.
		Error: func(w http.ResponseWriter, r *http.Request, status int, reason error) {
			h.writeMask(w, http.StatusNotFound)
		},
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		// The upgrade failed (gorilla already answered); the session stays
		// alive for the HTTP carrier to retry.
		return
	}
	sess.touch()
	carrier := &wsCarrier{sess: sess, conn: conn}
	carrier.run()
	mgr.deleteSession(sess)
}

// wsCarrier is one upgraded socket's pump pair.
type wsCarrier struct {
	sess  *Session
	conn  *websocket.Conn
	write sync.Mutex
}

// run drives the socket until it is lost. Every loss closes the session.
func (c *wsCarrier) run() {
	c.conn.SetReadLimit(WSPayloadCap)
	go c.writeLoop()
	defer c.conn.Close()
	for {
		msgType, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.BinaryMessage || len(data) > WSPayloadCap {
			// Rejected: text, or oversized. Closing the socket closes the
			// session (and every stream) through the deferred delete above.
			return
		}
		frames, perr := ParseAll(data, MaxPayload)
		if perr != nil {
			return
		}
		for _, f := range frames {
			if ValidateClientShape(f) != nil {
				return
			}
		}
		c.sess.mu.Lock()
		c.sess.applyFrames(frames)
		c.sess.mu.Unlock()
	}
}

// writeLoop drains the session's relay-to-client queue as binary messages.
// One writer goroutine keeps gorilla's write serialization trivial.
func (c *wsCarrier) writeLoop() {
	for {
		select {
		case <-c.sess.Done():
			_ = c.conn.Close()
			return
		case <-c.sess.pollSignal:
		}
		for {
			batch := c.sess.drainOut()
			if len(batch) == 0 {
				break
			}
			c.write.Lock()
			err := c.conn.WriteMessage(websocket.BinaryMessage, batch)
			c.write.Unlock()
			if err != nil {
				_ = c.conn.Close()
				return
			}
		}
	}
}
