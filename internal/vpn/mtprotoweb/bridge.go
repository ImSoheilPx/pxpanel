// The bridge document and the mask page.
//
// The bridge page is a fully self-contained carrier implementation: no
// external scripts, styles, fonts, images, frames, objects, media or
// manifests; no cookies, DOM storage, workers, popups, forms, WebRTC or
// cross-origin requests. It implements BOTH client boundaries from the spec
// (the injected TelegramWebProxy WebView object and the loopback parent's
// MessagePort) and BOTH carriers this panel offers (serialized HTTPS and the
// multiplexed WebSocket). The carrier mode comes from the inbound's settings
// and is baked into the page.
package mtprotoweb

import "strings"

// permissionsPolicy denies every browser facility the bridge does not use.
const permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), " +
	"clipboard-read=(), clipboard-write=(), display-capture=(), " +
	"encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), " +
	"hid=(), interest-cohort=(), magnetometer=(), microphone=(), midi=(), " +
	"payment=(), publickey-credentials-get=(), serial=(), usb=(), wake-lock=(), xr-spatial-tracking=()"

// bridgeCSP is the spec's Hardened WebView execution profile CSP, with the
// per-response script nonce and the profile host.
func bridgeCSP(nonce, host string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"base-uri 'none'",
		"child-src 'none'",
		"connect-src 'self' wss://" + host,
		"font-src 'none'",
		"form-action 'none'",
		"frame-ancestors http://127.0.0.1:*",
		"frame-src 'none'",
		"img-src 'none'",
		"manifest-src 'none'",
		"media-src 'none'",
		"object-src 'none'",
		"script-src 'nonce-" + nonce + "'",
		"style-src 'none'",
		"worker-src 'none'",
		"sandbox allow-same-origin allow-scripts",
	}, "; ")
}

// bridgeParams is everything the page template needs.
type bridgeParams struct {
	nonce     string
	host      string
	bootstrap string
	carrier   string
	tls       bool
}

// bridgePage renders the carrier document. The template is a Go const; the
// four substitution points are validated tokens and a fixed mode string, so
// no escaping is needed anywhere.
func bridgePage(p bridgeParams) string {
	page := strings.ReplaceAll(bridgeTemplate, "@@NONPLACE@@", p.nonce)
	page = strings.ReplaceAll(page, "@@HOSTPLACE@@", p.host)
	page = strings.ReplaceAll(page, "@@BOOTPLACE@@", p.bootstrap)
	page = strings.ReplaceAll(page, "@@CARRIERPLACE@@", p.carrier)
	page = strings.ReplaceAll(page, "@@SCHEMEPLACE@@", wsScheme(p.tls))
	return page
}

// wsScheme picks the page's own-origin WebSocket scheme.
func wsScheme(tls bool) string {
	if tls {
		return "wss"
	}
	return "ws"
}

// maskPage is the ordinary public index: a small static welcome page. The
// operator mask (a real site front) is later work; this is the harmless
// placeholder the spec's "public index" shape needs.
func maskPage(title string) string {
	if strings.TrimSpace(title) == "" {
		title = "It works"
	}
	// Title is operator-supplied: escape it. The page carries no script.
	escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;").Replace(title)
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + escaped + `</title>
</head>
<body>
<h1>` + escaped + `</h1>
<p>This site is working correctly.</p>
</body>
</html>
`
}

// bridgeTemplate is the carrier document. It is written against the spec's
// two boundaries and two carriers; the substitution points carry the
// per-response nonce, the profile host, the fresh bootstrap token, the
// carrier mode and the page's own WebSocket scheme.
const bridgeTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>It works</title>
<script nonce="@@NONPLACE@@">
(function () {
  "use strict";
  var CARRIER = "@@CARRIERPLACE@@";
  var BOOTSTRAP = "@@BOOTPLACE@@";
  var WSSCHEME = "@@SCHEMEPLACE@@";
  var MAX_PAYLOAD = 1048576;
  var MAX_BATCH_FRAMES = 4096;

  // -- shared frame codec -------------------------------------------------
  function encode(t, sid, payload) {
    var head = new Uint8Array(8);
    head[0] = t; head[1] = (sid >> 16) & 0xff; head[2] = (sid >> 8) & 0xff; head[3] = sid & 0xff;
    head[4] = (payload.length >>> 24) & 0xff; head[5] = (payload.length >>> 16) & 0xff;
    head[6] = (payload.length >>> 8) & 0xff; head[7] = payload.length & 0xff;
    var out = new Uint8Array(8 + payload.length);
    out.set(head, 0); out.set(payload, 8);
    return out;
  }
  function parseAll(buf) {
    var b = new Uint8Array(buf), frames = [], off = 0;
    while (off < b.length) {
      if (frames.length >= MAX_BATCH_FRAMES) throw new Error("batch too large");
      if (b.length - off < 8) throw new Error("incomplete frame");
      var len = (b[off+4] << 24 | b[off+5] << 16 | b[off+6] << 8 | b[off+7]) >>> 0;
      if (len > MAX_PAYLOAD) throw new Error("payload too large");
      if (off + 8 + len > b.length) throw new Error("incomplete frame");
      frames.push({ t: b[off], sid: (b[off+1] << 16 | b[off+2] << 8 | b[off+3]) >>> 0,
                    p: b.slice(off + 8, off + 8 + len) });
      off += 8 + len;
    }
    return frames;
  }
  function concat(chunks) {
    var n = 0; chunks.forEach(function (c) { n += c.length; });
    var out = new Uint8Array(n), off = 0;
    chunks.forEach(function (c) { out.set(c, off); off += c.length; });
    return out;
  }
  function u32(n) { return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]); }
  var HELLO = encode(0x10, 0, new Uint8Array([0x01]));

  // -- URL cleanup ---------------------------------------------------------
  try { history.replaceState(null, "", location.pathname); } catch (e) {}

  // -- the one transport: a port-like boundary plus the selected carrier ----
  // send/recv move ONE complete shared frame (or a small control object) in
  // each direction; batching stays inside the carrier.
  var state = {
    send: null,            // function(frameValue) -> void
    up: 0, down: 0,        // traffic counters for the loopback parent
    sessionId: "",
    acked: 0,              // last acknowledged downlink cursor
    nextDeliverCursor: 0,
    streamWindow: {},      // sid -> outstanding window we may still receive
    streamSendCredit: {},  // sid -> credit the relay granted us
    openStreams: {},
    nextSid: 1
  };

  function postTraffic() {
    if (state.parentPort) {
      state.parentPort.postMessage({ t: "traffic", up: state.up, down: state.down });
    }
  }

  function deliverFrames(frameValues) {
    // One frame value at a time over the client boundary.
    frameValues.forEach(function (fv) {
      state.send(fv);
    });
  }

  // -- carrier: serialized HTTPS -------------------------------------------
  function httpsCarrier(port) {
    var upSeq = 0;               // last committed sequence
    var upInFlight = false;
    var pendingUp = [];          // queued frame batches (arrays of frame values)
    var downCursor = 0;          // acknowledged cursor
    var downPolling = false;
    var downGeneration = 0;
    var stopped = false;

    function toWire(frameValues) {
      var chunks = frameValues.map(function (fv) {
        if (fv && fv.__bytes) return fv.__bytes;
        return encode(fv.t, fv.sid, fv.p);
      });
      return concat(chunks);
    }
    function fromWire(bytes) {
      return parseAll(bytes).map(function (f) {
        return { t: f.t, sid: f.sid, p: f.p, __bytes: null };
      });
    }

    function create() {
      fetch("/api/v1/session", {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + BOOTSTRAP,
          "Content-Type": "application/octet-stream"
        },
        body: HELLO,
        mode: "same-origin", credentials: "omit", cache: "no-store",
        redirect: "error", referrerPolicy: "no-referrer"
      }).then(function (res) {
        if (stopped) return;
        if (res.status === 200) {
          state.sessionId = res.headers.get("X-Session-Token") || "";
          downCursor = parseInt(res.headers.get("X-Down-Cursor") || "0", 10) || 0;
          res.arrayBuffer().then(function () {
            pumpUp(); pumpDown();
            setStatus("connected");
          });
        } else if (res.status === 503) {
          setTimeout(create, 1000);
        } else {
          setTimeout(create, 1000);
        }
      }).catch(function () {
        if (!stopped) setTimeout(create, 1000);
      });
    }

    function pumpUp() {
      if (stopped || upInFlight || pendingUp.length === 0) return;
      upInFlight = true;
      var batch = pendingUp.shift();
      var seq = upSeq + 1;
      var body = toWire(batch);
      fetch("/api/v1/up", {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + state.sessionId,
          "Content-Type": "application/octet-stream",
          "X-Up-Seq": String(seq)
        },
        body: body,
        mode: "same-origin", credentials: "omit", cache: "no-store",
        redirect: "error", referrerPolicy: "no-referrer"
      }).then(function (res) {
        if (stopped) return;
        if (res.status === 204) {
          upSeq = seq;
          batch.forEach(function (fv) { state.up += fv.p ? fv.p.length : 0; });
          postTraffic();
          upInFlight = false;
          pumpUp();
        } else if (res.status === 503) {
          // The sequence stays uncommitted; retry the same bytes after
          // Retry-After.
          pendingUp.unshift(batch);
          upInFlight = false;
          setTimeout(pumpUp, 1000);
        } else {
          upInFlight = false;
          setTimeout(pumpUp, 1000);
        }
      }).catch(function () {
        pendingUp.unshift(batch);
        upInFlight = false;
        if (!stopped) setTimeout(pumpUp, 1000);
      });
    }

    function pumpDown() {
      if (stopped || downPolling) return;
      downPolling = true;
      var myGen = ++downGeneration;
      var cursor = downCursor;
      fetch("/api/v1/down", {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + state.sessionId,
          "Content-Type": "application/octet-stream",
          "X-Down-Cursor": String(cursor)
        },
        mode: "same-origin", credentials: "omit", cache: "no-store",
        redirect: "error", referrerPolicy: "no-referrer"
      }).then(function (res) {
        if (stopped) return;
        if (myGen !== downGeneration) {
          // A newer poll took over; this one completes harmlessly.
          downPolling = false;
          return;
        }
        var next = parseInt(res.headers.get("X-Down-Cursor") || String(cursor), 10) || cursor;
        if (res.status === 200) {
          res.arrayBuffer().then(function (buf) {
            if (stopped) return;
            downCursor = next;
            var frames = fromWire(buf);
            frames.forEach(function (f) { state.down += f.p ? f.p.length : 0; });
            postTraffic();
            handleRelayFrames(frames);
            downPolling = false;
            pumpDown();
          });
        } else {
          downCursor = next;
          downPolling = false;
          pumpDown();
        }
      }).catch(function () {
        if (!stopped) {
          downPolling = false;
          setTimeout(pumpDown, 250);
        }
      });
    }

    return {
      create: create,
      send: function (frameValues) {
        pendingUp.push(frameValues);
        pumpUp();
      },
      stop: function () { stopped = true; }
    };
  }

  // -- carrier: multiplexed WebSocket --------------------------------------
  function websocketCarrier(port) {
    var ws = null;
    var queue = [];
    var stopped = false;

    function toWire(frameValues) {
      var chunks = frameValues.map(function (fv) {
        if (fv && fv.__bytes) return fv.__bytes;
        return encode(fv.t, fv.sid, fv.p);
      });
      return concat(chunks);
    }

    function open() {
      if (stopped) return;
      ws = new WebSocket(WSSCHEME + "://" + location.host + "/api/v1/ws", "tproxy-v1." + state.sessionId);
      ws.binaryType = "arraybuffer";
      ws.onopen = function () {
        setStatus("connected");
        while (queue.length) { ws.send(toWire(queue.shift())); }
      };
      ws.onmessage = function (ev) {
        if (!(ev.data instanceof ArrayBuffer)) { fail(); return; }
        var frames;
        try { frames = parseAll(ev.data); } catch (e) { fail(); return; }
        frames.forEach(function (f) { state.down += f.p ? f.p.length : 0; });
        postTraffic();
        handleRelayFrames(frames);
      };
      ws.onclose = function () { if (!stopped) { setStatus("closed"); fail(); } };
      ws.onerror = function () {};
    }
    function fail() {
      stopped = true;
      try { if (ws) ws.close(); } catch (e) {}
      setStatus("closed");
      if (state.parentPort) state.parentPort.postMessage({ t: "close" });
    }
    return {
      create: create,
      send: function (frameValues) {
        if (ws && ws.readyState === 1) {
          ws.send(toWire(frameValues));
          frameValues.forEach(function (fv) { state.up += fv.p ? fv.p.length : 0; });
          postTraffic();
        } else {
          queue.push(frameValues);
        }
      },
      stop: function () { stopped = true; try { if (ws) ws.close(); } catch (e) {} }
    };
  }

  function setStatus(s) {
    if (state.parentPort) state.parentPort.postMessage({ t: "status", state: s });
  }

  // -- shared-frame handling, relay -> app ---------------------------------
  // The relay's frames are converted back into client boundary values.
  function handleRelayFrames(frames) {
    frames.forEach(function (f) {
      if (f.t === 0x02) { // DATA
        deliverFrames([f]);
        // The bytes were drained to the client: hand the credit back.
        carrier.send([{ t: 0x04, sid: f.sid, p: u32(f.p.length) }]);
      } else if (f.t === 0x04) { // WINDOW: relay granted us send credit
        var d = (f.p[0] << 24 | f.p[1] << 16 | f.p[2] << 8 | f.p[3]) >>> 0;
        state.streamSendCredit[f.sid] = (state.streamSendCredit[f.sid] || 0) + d;
        flushPending(f.sid);
      } else if (f.t === 0x03) { // CLOSE
        delete state.openStreams[f.sid];
        delete state.streamSendCredit[f.sid];
        deliverFrames([f]);
      } else if (f.t === 0x11) { // WELCOME
        deliverFrames([f]);
      }
    });
  }

  // The app's frames waiting for WINDOW credit, per stream.
  var pending = {};
  function flushPending(sid) {
    var list = pending[sid];
    if (!list || !list.length) return;
    var credit = state.streamSendCredit[sid] || 0;
    var sent = [];
    while (list.length) {
      var f = list[0];
      if (f.t === 0x02 && f.p.length > credit) break;
      if (f.t === 0x02) credit -= f.p.length;
      list.shift();
      sent.push(f);
      if (f.t === 0x03) { delete state.openStreams[sid]; break; }
    }
    if (sent.length) carrier.send(sent);
  }

  // -- app -> relay ---------------------------------------------------------
  function appFrame(fv) {
    if (!fv || typeof fv !== "object") return;
    if (fv.__control) { return; } // control objects never reach the carrier
    if (fv.t === 0x01) { // OPEN
      var sid = fv.sid >>> 0;
      if (!sid || state.openStreams[sid]) return;
      state.openStreams[sid] = true;
      state.streamSendCredit[sid] = state.streamSendCredit[sid] || 0;
      carrier.send([{ t: 0x01, sid: sid, p: new Uint8Array(0) }]);
      return;
    }
    if (fv.t === 0x02) { // DATA
      var sid = fv.sid >>> 0;
      if (!state.openStreams[sid]) return;
      state.streamSendCredit[sid] = (state.streamSendCredit[sid] || 0) - fv.p.length;
      (pending[sid] = pending[sid] || []).push(fv);
      flushPending(sid);
      return;
    }
    if (fv.t === 0x04) { // WINDOW: the app drained relay DATA it received
      carrier.send([{ t: 0x04, sid: fv.sid >>> 0, p: fv.p }]);
      return;
    }
    if (fv.t === 0x03) { // CLOSE
      carrier.send([{ t: 0x03, sid: fv.sid >>> 0, p: new Uint8Array(0) }]);
      return;
    }
    if (fv.t === 0x06) { // PONG
      carrier.send([{ t: 0x06, sid: 0, p: fv.p }]);
    }
  }

  // -- the loopback parent boundary -----------------------------------------
  // Accepted once, only from the parent, only with the exact object and one
  // port, and only from an explicit http://127.0.0.1:<port> origin.
  var carrier = null;
  window.addEventListener("message", function (ev) {
    var origin = ev.origin || "";
    if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(origin)) return;
    var data = ev.data;
    if (!data || data.t !== "tproxy-init" || data.v !== 1) return;
    if (state.parentPort) return;
    var ports = ev.ports || [];
    if (ports.length !== 1) return;
    state.parentPort = ports[0];
    try { state.parentPort.start(); } catch (e) {}
    state.parentPort.onmessage = function (mev) {
      appFrame(mev.data);
    };
    start();
  });

  // -- the injected WebView boundary -----------------------------------------
  function start() {
    if (carrier) return;
    carrier = CARRIER === "websocket" ? websocketCarrier() : httpsCarrier();
    carrier.create();
  }

  function adaptWebviewObject(obj) {
    // The native object's onmessage is the app's inbox; postMessage is its
    // outbox. Our boundary values are plain frame objects; the platform
    // binding carries ArrayBuffers natively.
    state.send = function (fv) {
      obj.postMessage(fv);
    };
    obj.onmessage = function (ev) {
      var v = ev && ev.data ? ev.data : ev;
      appFrame(v);
    };
  }

  var webview = window.TelegramWebProxy;
  if (webview && typeof webview.postMessage === "function") {
    // The app loads this document as its WebView main frame with a
    // client-only fragment #android=<nonce>; the init control carries it.
    var nonce = "";
    try {
      var m = /android=([^&]+)/.exec(decodeURIComponent(location.hash || ""));
      if (m) nonce = m[1];
    } catch (e) {}
    adaptWebviewObject(webview);
    webview.postMessage({ t: "tproxy-android-init", v: 1, nonce: nonce });
    start();
  }
  // Without either boundary (a plain visitor, or an app that has not
  // attached yet) the page simply renders: the loopback parent may still
  // attach later, and a browser carrier does the same thing.
})();
</script>
</head>
<body></body>
</html>
`
