# Telegram Proxy Inbounds — Setup & Testing Guide (EN)

> Verified against pxpanel v1.0.26 on a live server with a real MTProto client.
> Applies to the two Telegram proxy protocols pxpanel serves: **MTProto-WEB** (recommended) and **MTProto** (the mtg plane, the classic option).

---

## 1. MTProto-WEB (recommended)

Telegram's WEB proxy type (Telegram Desktop 7.1+): the proxy is reached through an ordinary HTTPS bridge page.

1. **Inbounds → Add Inbound** → protocol **MTProto-WEB**.
   - **Host** is **required** — the bridge security is bound to it. A DNS name is strongly recommended (e.g. `tg.example.com` behind NGINX/CDN); a raw IP works for local testing.
   - **Secret mode**: `plain` (32 hex) or `dd` (padded). Click the dice to generate.
   - **Carrier**: `https` (the spec's original long-poll mode) or `websocket`.
   - **TLS on relay**: off by default — front the relay with your own TLS (NGINX/CDN). Turning it on requires cert/key paths.
   - **Backend port 0** (default) = auto-resolve to the panel's own MTProto listener.
2. Save. The relay starts in-binary (no extra process) and the **mask page** answers unauthenticated visitors with the `Maintenance` page.
3. The share link is the standard `tg://proxy?server=<host>&secret=<secret>` shape (no port parameter — WEB implies 443), shown on the inbound's link panel.

### Testing

1. `curl -I http://<host>:<port>/` → `200` with the Maintenance mask page.
2. Open `http://<host>:<port>/?bridge=<capability>` (the capability rides in the panel's bridge link) → the full bridge page loads.
3. Add the proxy in Telegram Desktop (WEB type) and connect.

## 2. Sponsored channels (@MTProxybot)

Sponsored mode credits the proxy traffic to a Telegram channel. The Sponsored-channel section lives on the **MTProto** (mtg) inbound form.

1. **First** keep the proxy in direct mode (no tag) and make sure a real client connects.
2. Open [@MTProxybot](https://t.me/MTProxybot) → `/newproxy` → give it `server:port` → the bot **connects to the running proxy to verify it**, then issues a 32-hex **ad tag** for this exact server.
3. Paste the tag into the inbound's **Sponsored channel** section (enable it) and save — the core restarts in middle-proxy mode.

> ⚠️ **The tag is server-bound.** A tag copied from another server (or an unregistered one) makes the middle-proxy leg fail and the proxy becomes unreachable for *every* client — this is the most common "my sponsored proxy is dead" cause. Always re-test with a real client right after enabling, and disable the tag again if clients stop connecting.

Per-client tags (Clients tab → sponsored override) credit that single client to a different channel.

## 3. MTProto (mtg plane — the classic option)

The classic MTProto inbound, served by the **mtg** sidecar. Each client carries a full FakeTLS secret (`ee…` + domain). Make sure the **MTPROTO core is installed** (Core Settings → install) before creating the inbound. Note: this plane has no per-transport switches — every client uses its FakeTLS secret.

## 4. Troubleshooting checklist

| Symptom | Cause | Fix |
|---|---|---|
| Sponsored proxy dead for everyone | Tag not issued **for this server** | Re-register with @MTProxybot, or disable the tag |
| MTProto-WEB relay not listening | **Host** left empty | Set the host and save |
| `ee` clients rejected | Telegram app too old for the FakeTLS profile | Update the Telegram app |
| Everything worked, then died after a reboot | Core not installed / not started | Core Settings → install/start the MTPROTO core |
