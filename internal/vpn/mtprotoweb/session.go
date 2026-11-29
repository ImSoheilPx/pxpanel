// Relay sessions: the bearer-token session table, the per-stream state
// machine (credits, queues, backends) and the downlink cursor logic.
//
// Everything here is in-memory and bounded. A session owns
//
//   - its streams: one backend TCP connection each (dialed at the profile's
//     loopback backend port — the client never chooses a destination),
//   - the shared frame queues: an uplink side (client DATA queued for the
//     backend socket, charged against the uplink budget) and a downlink side
//     (backend reads queued for the client, charged until the next cursor
//     acknowledges them),
//   - the WINDOW credit pair: 4 MiB initial credit each direction; client
//     DATA consumes the relay's receive credit and is granted back only once
//     the bytes reach the backend socket; backend reads consume the client's
//     grant and stop at zero.
//
// CLOSE is an abort on both sides: queued DATA is dropped, like the desktop
// client's existing TCP path, which never half-closes an MTProto socket.
package mtprotoweb

import (
	"context"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	vpnlog "github.com/ImSoheilPx/pxpanel/internal/vpn/log"
)

// Relay-side bounds. The frame codec's InitialStreamWindow/DataChunk/
// MaxTombstones are the wire contract; these are this relay's own queue
// budgets, sized so a healthy carrier never touches them.
const (
	// uplinkQueueBudget is the most unwritten client DATA one session may
	// hold: the /up 503 rule. A batch that cannot fit answers
	// 503+Retry-After with the sequence uncommitted.
	uplinkQueueBudget = 8 * 1024 * 1024
	// downlinkQueueBytes / downlinkQueueItems bound the relay-to-client
	// queue. Charges are encoded bytes plus ControlCharge per frame; the
	// delivered-but-unacknowledged batch keeps its charges until the next
	// cursor acknowledges it.
	downlinkQueueBytes = 8 * 1024 * 1024
	downlinkQueueItems = 4096
	// bootstrapTTL is the bridge token's two-minute lifetime (the spec's
	// session-creation window; the idempotent-retry binding lives as long).
	bootstrapTTL = 2 * time.Minute
	// maxStreamsPerSession is the per-session live-stream cap; over it, OPEN
	// is refused with CLOSE for that stream, never a session close.
	maxStreamsPerSession = 1024
	// openRateWindow / openRateMax are the per-session OPEN-rate limit.
	openRateWindow = time.Second
	openRateMax    = 64
	// dialTimeout bounds one backend dial.
	dialTimeout = 3 * time.Second
	// windowMax caps a stream's granted downlink credit so a hostile client
	// cannot grow it without bound.
	windowMax = 64 * 1024 * 1024
	// backendReadStall is how often a blocked backend reader re-checks its
	// credit and the queue budget (it also wakes on the dedicated signals).
	backendReadStall = 500 * time.Millisecond
)

// downPollWaitDuration is how long a /down poll parks before answering 204
// (the spec's "idle long-poll period" is the operator's tuning, not a wire
// constant). A var so tests can shrink it.
var downPollWaitDuration = 25 * time.Second

// profile is one bound inbound's serving context: everything the relay
// handler and the sessions need from the settings, resolved once per
// reconcile.
type profile struct {
	inboundId   int
	port        int
	host        string
	capability  string
	carrierMode string
	maskTitle   string
	tlsEnable   bool
	backendPort int
	maxSessions int
	idleTimeout time.Duration
	fingerprint string
}

// bootstrap is a two-minute bearer capability minted per bridge-page render.
// First successful consumption binds the created session so a byte-identical
// creation retry is idempotent.
type bootstrap struct {
	token     string
	issuedAt  time.Time
	issuerIP  string
	profile   *profile
	session   *Session
	helloHash [32]byte
}

// stream is one logical client stream and its backend connection.
type stream struct {
	id      uint32
	backend net.Conn
	// creditMu guards the credits and the write queue. It is taken on the
	// frame-apply path and by the pumps, and must never be held while taking
	// the session mutex.
	creditMu   sync.Mutex
	upCredit   int64 // relay's grant to the client (client -> backend)
	downCredit int64 // client's grant to the relay (backend -> client)

	writeChunks [][]byte
	writeBytes  int

	writeWake  chan struct{}
	creditWake chan struct{}
	closeOnce  sync.Once
	closed     chan struct{}
}

func newStream(id uint32, backend net.Conn) *stream {
	return &stream{
		id:         id,
		backend:    backend,
		upCredit:   InitialStreamWindow,
		downCredit: InitialStreamWindow,
		writeWake:  make(chan struct{}, 1),
		creditWake: make(chan struct{}, 1),
		closed:     make(chan struct{}),
	}
}

// Session is one authenticated relay session.
type Session struct {
	token   string
	profile *profile
	carrier string
	// remoteIP is the address that submitted the first valid creation
	// request (the spec accounts the session against it).
	remoteIP string
	started  time.Time

	// lastActive is unix nanos, bumped by every authenticated request and
	// every WebSocket message; the janitor closes idle sessions. Atomic
	// because the janitor reads it across the manager lock, not the
	// session's.
	lastActive atomic.Int64

	// mu guards all of the state below. Long polls wait on channels, never
	// under this lock.
	mu             sync.Mutex
	streams        map[uint32]*stream
	tombstones     map[uint32]struct{}
	tombstoneOrder []uint32
	openTimes      []time.Time

	// uplink sequencing: upSeq is the last committed sequence, upBody its
	// byte-identical retry source.
	upSeq  uint64
	upBody []byte

	// downlink cursor state: delivered is the replayable batch,
	// deliveredCursor the cursor it was delivered under, acked the last
	// cursor the client acknowledged.
	acked           uint64
	delivered       []byte
	deliveredCursor uint64
	deliveredBytes  int
	deliveredItems  int

	// outFrames is the pending relay-to-client queue. downChargedBytes/Items
	// cover outFrames plus the delivered batch.
	outFrames        [][]byte
	downChargedBytes int
	downChargedItems int

	// upPendingBytes is the unwritten client DATA the session holds.
	upPendingBytes int

	// downGen is the poll generation: a newer poll bumps it and an older
	// parked poll completes as 204 (newest poll wins).
	downGen uint64

	// stopped is set by Close under mu; a session that has stopped accepts
	// no new streams.
	stopped bool

	// signals (all cap-1, dirty-wake semantics)
	pollSignal  chan struct{}
	freedSignal chan struct{}

	done      chan struct{}
	closeOnce sync.Once
}

func newSession(token string, prof *profile, carrier, remoteIP string) *Session {
	return &Session{
		token:       token,
		profile:     prof,
		carrier:     carrier,
		remoteIP:    remoteIP,
		started:     time.Now(),
		streams:     map[uint32]*stream{},
		tombstones:  map[uint32]struct{}{},
		pollSignal:  make(chan struct{}, 1),
		freedSignal: make(chan struct{}, 1),
		done:        make(chan struct{}),
	}
}

// touch refreshes the idle clock.
func (s *Session) touch() {
	s.mu.Lock()
	s.touchLocked()
	s.mu.Unlock()
}

func (s *Session) touchLocked() {
	s.lastActive.Store(time.Now().UnixNano())
}

// idleFor reports how long since the last authenticated activity.
func (s *Session) idleFor() time.Duration {
	return time.Since(time.Unix(0, s.lastActive.Load()))
}

// Close tears the session down: every stream's backend is closed (dropping
// queued DATA on both sides) and every carrier pump unblocks. Idempotent.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		streams := make([]*stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = map[uint32]*stream{}
		s.mu.Unlock()
		// Closing done AFTER the flag so a concurrent handleOpen either sees
		// stopped under mu or is already in the snapshot above.
		close(s.done)
		for _, st := range streams {
			st.abortBackend()
		}
	})
}

// Done exposes the session's close signal to the carrier pumps.
func (s *Session) Done() <-chan struct{} { return s.done }

// signal wakes one parked waiter on a cap-1 channel.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// ----------------------------------------------------------------------- //
//  Stream bookkeeping (session.mu held)
// ----------------------------------------------------------------------- //

// tombstone remembers a closed stream id so a late well-formed frame from the
// close race is ignored instead of failing anything.
// Session.mu held.
func (s *Session) tombstone(id uint32) {
	if _, dup := s.tombstones[id]; dup {
		return
	}
	s.tombstones[id] = struct{}{}
	s.tombstoneOrder = append(s.tombstoneOrder, id)
	for len(s.tombstoneOrder) > MaxTombstones {
		oldest := s.tombstoneOrder[0]
		s.tombstoneOrder = s.tombstoneOrder[1:]
		delete(s.tombstones, oldest)
	}
}

func (s *Session) isTombstoned(id uint32) bool {
	_, dead := s.tombstones[id]
	return dead
}

// openRateOK enforces the OPEN-rate limit; false means this OPEN must be
// refused with a CLOSE for its stream.
// Session.mu held.
func (s *Session) openRateOK() bool {
	now := time.Now()
	kept := s.openTimes[:0]
	for _, t := range s.openTimes {
		if now.Sub(t) < openRateWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= openRateMax {
		s.openTimes = kept
		return false
	}
	s.openTimes = append(kept, now)
	return true
}

// enqueueOut appends one encoded frame to the relay-to-client queue under the
// charge budget. Session.mu held.
func (s *Session) enqueueOut(encoded []byte) bool {
	charge := len(encoded) + ControlCharge
	if s.downChargedBytes+charge > downlinkQueueBytes || s.downChargedItems+1 > downlinkQueueItems {
		return false
	}
	s.outFrames = append(s.outFrames, encoded)
	s.downChargedBytes += charge
	s.downChargedItems++
	return true
}

// enqueueOutForced appends without the budget check — reserved for session
// control frames (a CLOSE refusing an OPEN), which the spec's reserved
// headroom exists for.
// Session.mu held.
func (s *Session) enqueueOutForced(encoded []byte) {
	s.outFrames = append(s.outFrames, encoded)
	s.downChargedBytes += len(encoded) + ControlCharge
	s.downChargedItems++
}

// queueClose queues a CLOSE for one stream id: an OPEN refusal, a backend
// failure, or the relay's own abort notice.
// Session.mu held.
func (s *Session) queueClose(id uint32) {
	s.enqueueOutForced(AppendFrame(nil, Close, id, nil))
	signal(s.pollSignal)
}

// ----------------------------------------------------------------------- //
//  Frame application (client -> relay)
// ----------------------------------------------------------------------- //

// applyFrames applies one validated client batch. It never fails the session:
// per-stream problems answer CLOSE for that stream.
// Session.mu held.
func (s *Session) applyFrames(frames []Frame) {
	for _, f := range frames {
		s.applyFrame(f)
	}
}

func (s *Session) applyFrame(f Frame) {
	if f.StreamID == 0 {
		// Only PONG reaches here (ValidateClientShape); the relay emits no
		// PING in v1, so the echo token is accepted and ignored.
		return
	}
	if f.StreamID > MaxStreamID {
		return
	}
	st := s.streams[f.StreamID]
	switch f.Type {
	case Open:
		s.handleOpen(f.StreamID, st)
	case Data:
		switch {
		case st != nil:
			st.acceptClientData(f.Payload)
			s.upPendingBytes += len(f.Payload)
		case s.isTombstoned(f.StreamID):
			// Late frame from a close race: acknowledged and ignored.
		default:
			s.queueClose(f.StreamID)
		}
	case Window:
		amount, err := WindowAmount(f.Payload)
		if err != nil {
			return
		}
		switch {
		case st != nil:
			st.grantWindow(int64(amount))
		case s.isTombstoned(f.StreamID):
		default:
			s.queueClose(f.StreamID)
		}
	case Close:
		switch {
		case st != nil:
			s.abortStreamLocked(f.StreamID, st, "client CLOSE")
		case s.isTombstoned(f.StreamID):
		default:
			// CLOSE of a stream that never existed: nothing to abort; the id
			// becomes a tombstone so late frames stay harmless.
			s.tombstone(f.StreamID)
		}
	}
}

// handleOpen creates one stream: dial the profile's backend, register it, and
// start the two pump goroutines. Every refusal is a CLOSE for that stream id,
// never a session close.
// Session.mu held.
func (s *Session) handleOpen(id uint32, existing *stream) {
	if s.stopped {
		// The session is closing; nothing may dial.
		s.tombstone(id)
		return
	}
	if existing != nil {
		// Stream ids are never reused during a session.
		s.queueClose(id)
		return
	}
	if _, dead := s.tombstones[id]; dead {
		s.queueClose(id)
		return
	}
	if len(s.streams) >= maxStreamsPerSession {
		vpnlog.Debug("MTProto-Web: OPEN refused for inbound", s.profile.inboundId,
			": per-session stream cap reached")
		s.tombstone(id)
		s.queueClose(id)
		return
	}
	if !s.openRateOK() {
		vpnlog.Debug("MTProto-Web: OPEN refused for inbound", s.profile.inboundId,
			": OPEN rate limit reached")
		s.tombstone(id)
		s.queueClose(id)
		return
	}
	if s.profile.backendPort <= 0 {
		vpnlog.Warning("MTProto-Web: OPEN refused for inbound", s.profile.inboundId,
			": no backend port (no enabled mtproto inbound and no backendPort override)")
		s.tombstone(id)
		s.queueClose(id)
		return
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.profile.backendPort))
	dialer := net.Dialer{Timeout: dialTimeout}
	backend, err := dialer.DialContext(context.Background(), "tcp", address)
	if err != nil {
		vpnlog.Debug("MTProto-Web: backend dial failed for inbound", s.profile.inboundId,
			"stream", id, ":", err)
		s.tombstone(id)
		s.queueClose(id)
		return
	}
	st := newStream(id, backend)
	s.streams[id] = st
	go s.writePump(st)
	go s.readPump(st)
}

// ----------------------------------------------------------------------- //
//  Stream pumps
// ----------------------------------------------------------------------- //

// acceptClientData queues client payload for the backend socket, consuming
// the relay's receive credit. Over-credit DATA is a violation: the stream is
// aborted (never the session).
func (st *stream) acceptClientData(payload []byte) {
	st.creditMu.Lock()
	defer st.creditMu.Unlock()
	if int64(len(payload)) > st.upCredit {
		// The client sent outside the granted window: abort the stream. This
		// closes the backend and drops everything queued on both sides.
		st.abortLocked()
		return
	}
	st.upCredit -= int64(len(payload))
	chunk := make([]byte, len(payload))
	copy(chunk, payload)
	st.writeChunks = append(st.writeChunks, chunk)
	st.writeBytes += len(chunk)
	signal(st.writeWake)
}

// grantWindow returns drained bytes to the backend reader's credit.
func (st *stream) grantWindow(delta int64) {
	st.creditMu.Lock()
	defer st.creditMu.Unlock()
	if st.downCredit+delta > windowMax {
		delta = windowMax - st.downCredit
		if delta < 0 {
			delta = 0
		}
	}
	st.downCredit += delta
	signal(st.creditWake)
}

// refundUp returns written bytes to the client's send credit; the caller
// queues the WINDOW grant frames.
func (st *stream) refundUp(n int) {
	st.creditMu.Lock()
	st.upCredit += int64(n)
	st.creditMu.Unlock()
}

// takeWrite drains the pending write chunks.
func (st *stream) takeWrite() [][]byte {
	st.creditMu.Lock()
	defer st.creditMu.Unlock()
	chunks := st.writeChunks
	st.writeChunks = nil
	st.writeBytes = 0
	return chunks
}

// readBudget returns how many backend bytes the client's credit still allows.
func (st *stream) readBudget() int {
	st.creditMu.Lock()
	defer st.creditMu.Unlock()
	if st.downCredit <= 0 {
		return 0
	}
	if st.downCredit < DataChunk {
		return int(st.downCredit)
	}
	return DataChunk
}

// payRead charges one backend read against the client's credit.
func (st *stream) payRead(n int) {
	st.creditMu.Lock()
	st.downCredit -= int64(n)
	st.creditMu.Unlock()
}

// writePump pushes queued client DATA into the backend socket and grants the
// bytes back as WINDOW only after they reached it.
func (s *Session) writePump(st *stream) {
	for {
		select {
		case <-st.closed:
			return
		case <-s.done:
			st.abortBackend()
			return
		case <-st.writeWake:
		}
		for {
			chunks := st.takeWrite()
			if len(chunks) == 0 {
				break
			}
			written := 0
			failed := false
			for _, chunk := range chunks {
				if _, err := st.backend.Write(chunk); err != nil {
					st.abortBackend()
					s.abortStream(st.id, "backend write failed")
					failed = true
					break
				}
				written += len(chunk)
			}
			if failed {
				return
			}
			// Bytes reached the backend socket: the credit comes back and one
			// coalesced WINDOW grant goes to the client per drain pass.
			st.refundUp(written)
			s.mu.Lock()
			s.enqueueOut(AppendFrame(nil, Window, st.id, WindowPayload(uint32(written))))
			s.mu.Unlock()
			signal(s.pollSignal)
		}
	}
}

// readPump reads the backend within the client's credit and queues DATA for
// the downlink batch. Zero credit pauses the reads; downlink charge-budget
// exhaustion pauses them too, until an acknowledgement frees capacity.
func (s *Session) readPump(st *stream) {
	buf := make([]byte, DataChunk)
	for {
		select {
		case <-st.closed:
			return
		case <-s.done:
			st.abortBackend()
			return
		default:
		}
		budget := st.readBudget()
		if budget <= 0 {
			// Zero client credit: backend reads stop until a WINDOW returns.
			select {
			case <-st.closed:
				return
			case <-s.done:
				st.abortBackend()
				return
			case <-st.creditWake:
			case <-time.After(backendReadStall):
			}
			continue
		}
		if !s.awaitDownBudget(st) {
			return
		}
		n, err := st.backend.Read(buf[:budget])
		if n > 0 {
			st.payRead(n)
			encoded := AppendFrame(nil, Data, st.id, buf[:n])
			s.mu.Lock()
			s.enqueueOut(encoded)
			s.mu.Unlock()
			signal(s.pollSignal)
		}
		if err != nil {
			st.abortBackend()
			s.abortStream(st.id, "backend read closed")
			return
		}
	}
}

// awaitDownBudget blocks until the downlink charge budget can admit one more
// frame, the stream or session dies, or the stall tick re-checks. False means
// the pump must exit.
func (s *Session) awaitDownBudget(st *stream) bool {
	for {
		s.mu.Lock()
		ok := s.downChargedBytes+DataChunk+ControlCharge <= downlinkQueueBytes &&
			s.downChargedItems+1 <= downlinkQueueItems
		s.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-st.closed:
			return false
		case <-s.done:
			st.abortBackend()
			return false
		case <-s.freedSignal:
		case <-time.After(backendReadStall):
		}
	}
}

// abortStream tears one stream down: the backend is closed, queued DATA is
// dropped on both sides, and the id becomes a tombstone. Session.mu NOT held.
func (s *Session) abortStream(id uint32, why string) {
	s.mu.Lock()
	st := s.streams[id]
	if st == nil {
		s.mu.Unlock()
		return
	}
	delete(s.streams, id)
	s.tombstone(id)
	s.mu.Unlock()
	st.abortBackend()
	vpnlog.Debug("MTProto-Web: stream", id, "closed for inbound", s.profile.inboundId, ":", why)
}

// abortStreamLocked is abortStream for callers already holding session.mu.
// Session.mu held.
func (s *Session) abortStreamLocked(id uint32, st *stream, why string) {
	delete(s.streams, id)
	s.tombstone(id)
	st.abortBackend()
	vpnlog.Debug("MTProto-Web: stream", id, "closed for inbound", s.profile.inboundId, ":", why)
}

// abortBackend closes the backend socket once. This is the abort that drops
// queued DATA on the backend side.
func (st *stream) abortBackend() {
	st.closeOnce.Do(func() {
		close(st.closed)
		_ = st.backend.Close()
	})
}

// abortLocked is abortBackend for a caller already holding st.creditMu (the
// over-credit violation path).
// st.creditMu held.
func (st *stream) abortLocked() {
	st.closeOnce.Do(func() {
		close(st.closed)
		_ = st.backend.Close()
	})
}

// ----------------------------------------------------------------------- //
//  Uplink batches (/up)
// ----------------------------------------------------------------------- //

// uplinkAdmissible reports whether a batch's DATA total fits the uplink
// budget. Session.mu held.
func (s *Session) uplinkAdmissible(batchDataBytes int) bool {
	return s.upPendingBytes+batchDataBytes <= uplinkQueueBudget
}

// commitUp applies one validated batch under sequence seq, remembering the
// body for byte-identical retries.
// Session.mu held.
func (s *Session) commitUp(seq uint64, body []byte, frames []Frame) {
	for _, f := range frames {
		if f.Type == Data {
			s.upPendingBytes += len(f.Payload)
		}
	}
	s.upSeq = seq
	s.upBody = append([]byte(nil), body...)
	s.applyFrames(frames)
}

// ----------------------------------------------------------------------- //
//  Downlink batches (/down)
// ----------------------------------------------------------------------- //

// downPoll is one poll's outcome.
type downPoll struct {
	status int    // 200 or 204
	cursor uint64 // the X-Down-Cursor to answer with
	body   []byte // the batch for 200
}

// pollDown runs one downlink poll. Newest poll wins: a newer poll parks over
// an older one, which completes immediately as 204 with its own cursor.
// Repeating the old cursor replays the unacknowledged batch byte-for-byte.
func (s *Session) pollDown(cursor uint64) downPoll {
	deadline := time.Now().Add(downPollWaitDuration)
	for {
		s.mu.Lock()
		s.touchLocked()
		// A higher cursor acknowledges everything up to it: the client is
		// authoritative about what it consumed.
		if cursor > s.acked {
			s.acked = cursor
		}
		// Acknowledge the delivered batch once the cursor has passed it.
		if s.delivered != nil && cursor >= s.deliveredCursor {
			s.releaseDeliveredLocked()
		}
		if s.delivered != nil && cursor < s.deliveredCursor {
			// Repeating the old cursor replays byte-for-byte.
			body := append([]byte(nil), s.delivered...)
			cursorOut := s.deliveredCursor
			s.mu.Unlock()
			return downPoll{status: 200, cursor: cursorOut, body: body}
		}
		if len(s.outFrames) > 0 {
			batch := s.takeOutLocked()
			s.delivered = batch
			s.deliveredBytes, s.deliveredItems = batchCharge(batch), batchItems(batch)
			s.deliveredCursor = s.acked + 1
			cursorOut := s.deliveredCursor
			s.mu.Unlock()
			return downPoll{status: 200, cursor: cursorOut, body: batch}
		}
		// Park: register this generation, then wait. A newer poll bumps the
		// generation and this one completes as 204 with its own cursor.
		gen := s.bumpGenerationLocked()
		s.mu.Unlock()

		wait := time.Until(deadline)
		if wait <= 0 {
			return downPoll{status: 204, cursor: cursor}
		}
		select {
		case <-s.done:
			return downPoll{status: 204, cursor: cursor}
		case <-s.pollSignal:
		case <-time.After(wait):
			return downPoll{status: 204, cursor: cursor}
		}
		if s.generationChanged(gen) {
			// A newer poll took over; complete harmlessly.
			return downPoll{status: 204, cursor: cursor}
		}
	}
}

// releaseDeliveredLocked drops the delivered batch and its charges, waking
// paused backend readers.
// Session.mu held.
func (s *Session) releaseDeliveredLocked() {
	if s.delivered == nil {
		return
	}
	s.delivered = nil
	s.downChargedBytes -= s.deliveredBytes
	s.downChargedItems -= s.deliveredItems
	s.deliveredBytes, s.deliveredItems = 0, 0
	signal(s.freedSignal)
}

// takeOutLocked moves the pending queue into one batch. The batch's charges
// stay counted: they move with it into the delivered slot.
// Session.mu held.
func (s *Session) takeOutLocked() []byte {
	var batch []byte
	for _, f := range s.outFrames {
		batch = append(batch, f...)
	}
	s.outFrames = nil
	return batch
}

// ----------------------------------------------------------------------- //
//  WebSocket carrier drain
// ----------------------------------------------------------------------- //

// drainOut returns every queued relay-to-client frame as one message body.
// Ordering replaces the HTTP cursor machinery: a WebSocket loss closes the
// session, so there is nothing to replay.
func (s *Session) drainOut() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touchLocked()
	if len(s.outFrames) == 0 {
		return nil
	}
	batch := s.takeOutLocked()
	// The WS carrier never builds a delivered batch, so the frames' charges
	// leave the budget with them.
	s.downChargedBytes -= batchCharge(batch)
	s.downChargedItems -= batchItems(batch)
	signal(s.freedSignal)
	return batch
}

// batchCharge prices a whole-frame batch: encoded bytes plus one control
// charge per frame (the pending-limits rule).
func batchCharge(batch []byte) int {
	return len(batch) + ControlCharge*batchItems(batch)
}

// batchItems walks complete frame headers to count a batch's frames.
func batchItems(batch []byte) int {
	items := 0
	rest := batch
	for len(rest) >= HeaderSize {
		length := int(uint32(rest[4])<<24 | uint32(rest[5])<<16 | uint32(rest[6])<<8 | uint32(rest[7]))
		full := HeaderSize + length
		if full > len(rest) {
			break
		}
		items++
		rest = rest[full:]
	}
	return items
}

// ----------------------------------------------------------------------- //
//  Poll generation
// ----------------------------------------------------------------------- //

func (s *Session) bumpGenerationLocked() uint64 {
	s.downGen++
	return s.downGen
}

func (s *Session) generationChanged(gen uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.downGen != gen
}

// ----------------------------------------------------------------------- //
//  Manager
// ----------------------------------------------------------------------- //

// manager owns the bound listeners, the bootstrap table and the live
// sessions. It is a package-level singleton — like the SSH gateway's manager
// — because the traffic job and the reconcile hooks drive zero-value service
// copies, so the state cannot live on the service struct.
type manager struct {
	mu         sync.Mutex
	listeners  map[int]*listener
	bootstraps map[string]*bootstrap
	sessions   map[string]*Session
}

var mgr = newManager()

func newManager() *manager {
	return &manager{
		listeners:  map[int]*listener{},
		bootstraps: map[string]*bootstrap{},
		sessions:   map[string]*Session{},
	}
}

// issueBootstrap mints the bridge page's two-minute bearer capability,
// accounted against the requesting address and bound to the profile it was
// rendered for.
func (m *manager) issueBootstrap(ip string, prof *profile) string {
	token := newToken()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bootstraps[token] = &bootstrap{
		token:    token,
		issuedAt: time.Now(),
		issuerIP: ip,
		profile:  prof,
	}
	return token
}

// createSession authenticates a bootstrap, enforces the capacity cap and
// binds the new session. The returned shapes:
//
//	sess != nil      — success (or an idempotent byte-identical retry
//	                   returning the session the bootstrap created);
//	capacity == true — the profile is full: answer 503+Retry-After; the
//	                   bootstrap stays unconsumed so the byte-identical
//	                   creation request can retry;
//	otherwise        — unknown/expired bootstrap, or a retry with a different
//	                   body: the ordinary unknown-static-path response.
func (m *manager) createSession(token string, helloHash [32]byte, carrier, remoteIP string) (sess *Session, capacity bool, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	boot, found := m.bootstraps[token]
	if !found || time.Since(boot.issuedAt) > bootstrapTTL {
		if found {
			delete(m.bootstraps, token)
		}
		return nil, false, false
	}
	if boot.session != nil {
		// Idempotent retry: the same bootstrap with a byte-identical creation
		// body returns the session it created.
		if boot.helloHash == helloHash {
			return boot.session, false, true
		}
		return nil, false, false
	}
	prof := boot.profile
	if prof == nil || len(m.sessionsForProfileLocked(prof)) >= prof.maxSessions {
		// Capacity exhaustion: the bootstrap remains unconsumed.
		return nil, true, false
	}
	sess = newSession(newToken(), prof, carrier, remoteIP)
	m.sessions[sess.token] = sess
	boot.session = sess
	boot.helloHash = helloHash
	return sess, false, true
}

// sessionsForProfileLocked counts the live sessions of one profile.
// m.mu held.
func (m *manager) sessionsForProfileLocked(prof *profile) []*Session {
	var out []*Session
	for _, sess := range m.sessions {
		if sess.profile == prof {
			out = append(out, sess)
		}
	}
	return out
}

// getSession returns the live session for a bearer token.
func (m *manager) getSession(token string) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[token]
}

// deleteSession closes and removes one session (the DELETE endpoint).
func (m *manager) deleteSession(sess *Session) {
	m.mu.Lock()
	if cur, ok := m.sessions[sess.token]; ok && cur == sess {
		delete(m.sessions, sess.token)
	}
	m.mu.Unlock()
	sess.Close()
}

// sweepLocked expires the bootstrap table and idle sessions.
// m.mu held.
func (m *manager) sweepLocked() {
	now := time.Now()
	for token, boot := range m.bootstraps {
		// The idempotent-retry binding lives exactly as long as the bootstrap.
		if now.Sub(boot.issuedAt) > bootstrapTTL {
			delete(m.bootstraps, token)
		}
	}
	for token, sess := range m.sessions {
		if sess.idleFor() > sess.profile.idleTimeout {
			delete(m.sessions, token)
			go sess.Close()
		}
	}
}

// startJanitor runs the expiry loop for the process's lifetime (the panel
// binary's lifetime is the sidecar's lifetime).
func (m *manager) startJanitor() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			m.mu.Lock()
			m.sweepLocked()
			m.mu.Unlock()
		}
	}()
}

func init() {
	mgr.startJanitor()
}
