# pxpanel v1.0.26

![Version](https://img.shields.io/badge/version-1.0.26-blue) ![Stable](https://img.shields.io/badge/release-stable-brightgreen) ![CI](https://img.shields.io/badge/CI-12%2F12%20%E2%9C%93-brightgreen) ![CodeQL](https://img.shields.io/badge/CodeQL-passed-brightgreen) ![E2E](https://img.shields.io/badge/real--client%20E2E-ee%20%E2%9C%93-success) ![Tests](https://img.shields.io/badge/frontend%20tests-2283%20%E2%9C%93-success) ![Guides](https://img.shields.io/badge/guides-EN%20%2B%20FA-blueviolet)

> 🗑️ **MTProto-C removed** — the panel now ships **MTProto-WEB (recommended)** and **MTProto (mtg)** · 🐛 **Fixed: MTProto inbounds that never started** (carried-over secrets) — root cause verified live with a real client.

---

## 🗑️ Removed: MTProto-C

The **MTProto-C** protocol is gone from the panel entirely:

- the protocol picker entry, its inbound form and its client handling
- the **MTProto-C card** in Core Settings and its control actions
- the share-link path, the sidecar plane and its traffic rollup
- existing MTProto-C inbounds are cleaned up automatically on upgrade

The Telegram proxies are now **MTProto-WEB** (recommended) and **MTProto** (mtg). The bilingual setup guides were updated accordingly.

## 🐛 Fixed: MTProto (mtg) inbounds never started

**Root cause (verified against a live server):** a client secret carried over from another plane — a *bare* 32-hex value — was silently rejected by the desired-sidecar builder. With zero usable clients the whole inbound dropped out of the desired set, so the core stayed **Stopped** and even explicit restarts did nothing (no config rendered, no process spawned, no diagnostic).

**Fix (two layers):**

- every client add/update now heals the secret into the canonical FakeTLS form (`ee` + hex + fronting domain) — the inbound save path already did this; the client path was the gap
- the reconcile job **self-heals and persists** existing inbounds, so broken rows recover on upgrade with no action required

Verified live after deploy: the sidecar starts, the listener binds, and a real MTProto client completes a full key exchange through the tunnel.

## 🧹 Housekeeping

- GitHub release titles are now the bare version number; historical release titles were normalized.
- Frontend tests: 262 files / 2 283 tests green; `go vet` clean; codegen re-run (`openapi.json` regenerated).

---

**Upgrade note:** MTProto-C inbounds cannot be migrated by design — recreate them as **MTProto-WEB** or **MTProto** if you still run one. Existing MTProto (mtg) inbounds heal themselves on first boot.
