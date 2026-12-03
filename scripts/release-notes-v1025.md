# pxpanel v1.0.25

![Version](https://img.shields.io/badge/version-1.0.25-blue) ![Stable](https://img.shields.io/badge/release-stable-brightgreen) ![CI](https://img.shields.io/badge/CI-12%2F12%20%E2%9C%93-brightgreen) ![CodeQL](https://img.shields.io/badge/CodeQL-passed-brightgreen) ![E2E](https://img.shields.io/badge/real--client%20E2E-dd%20%2B%20ee%20%E2%9C%93-success) ![Guides](https://img.shields.io/badge/guides-EN%20%2B%20FA-blueviolet) ![Tests](https://img.shields.io/badge/frontend%20tests-2284%20%E2%9C%93-success)

> 🐛 **Fixed: Secure (dd) / FakeTLS (ee) transports not connecting** — root cause found and verified live with a real MTProto client · 📣 sponsored section on the legacy MTProto plane verified · 🌐 MTProto-WEB verified live · 📚 new bilingual guides.

---

## 🐛 Fixed: dd / ee transports refused to connect

**Root cause (verified against a live server):** the MTProto-C share links carried the client's **bare secret** — i.e. a *classic-format* `tg://proxy` link. That link worked while **Classic transport** was enabled, and was refused as an unknown transport the moment Classic was turned off (with Secure/FakeTLS on) — exactly the reported breakage.

**Fix:** the link builder now derives the secret from the client's transport modes:

- **FakeTLS (ee)** on → `ee<secret><FakeTLS-domain-hex>` (preferred, one link)
- **Secure (dd)** on → `dd<secret>` (an extra link)
- **Classic** only → the bare secret

One link per enabled mode, matching the core's own link output, covered by a unit test. Verified live: a real MTProto client completed a **full key exchange through the tunnel on both the dd and the ee path** against the deployed panel.

> ⚠️ After upgrading: if a Telegram app still holds an old link from before a transport change, **delete that proxy entry and re-add it from the fresh link** — stale classic-format links stay broken by design (the core refuses unknown transports).

## 📣 Sponsored section on the legacy MTProto plane — verified

The inbound-level sponsored tag on the original MTProto (mtg) plane reaches the mtg secrets contract, and the section renders the same middle-proxy warning as MTProto-C: the @MTProxybot tag must be issued **for this server** (the bot verifies the running proxy), otherwise the middle-proxy leg fails and the proxy becomes unreachable.

## 🌐 MTProto-WEB verified live

The WEB-proxy relay was created and exercised end-to-end on the live panel: in-binary startup, automatic backend resolution to the panel's own MTProto listener, the **Maintenance mask page** for unauthenticated visitors, and the **HMAC-gated bridge page** (the capability derivation confirmed against the running relay).

## 📚 New bilingual setup guides

[`docs/telegram-proxy-guide.en.md`](https://github.com/ImSoheilPx/pxpanel/blob/main/docs/telegram-proxy-guide.en.md) and [`docs/telegram-proxy-guide.fa.md`](https://github.com/ImSoheilPx/pxpanel/blob/main/docs/telegram-proxy-guide.fa.md) — step-by-step setup and testing for all three Telegram protocols, written from the verified live procedures: the transport-selection matrix, the @MTProxybot registration flow, the MTProto-WEB host/carrier notes, and the troubleshooting checklist (including the stale-classic-link pitfall above).

## 🧪 Quality gates

- Frontend: **2284/2284** tests (262 files), `tsc`/oxlint/oxfmt clean.
- Backend: vet / gofumpt / golangci-lint **0 issues**; new secret-variant unit test green on linux.
- Live verification: panel-API-driven inbound create/update/delete, sidecar reconcile, real-client tunnel round trips (dd + ee), MTProto-WEB HTTP surface — all green on the production server before this release.

---

## 📦 Install / Upgrade

```bash
# fresh install
bash <(curl -Ls https://raw.githubusercontent.com/ImSoheilPx/pxpanel/v1.0.25/install.sh)

# upgrade an existing install: menu → update, or
pxpanel update
```

Assets: `pxpanel-linux-<arch>.tar.gz` (+ `.sha256`) for amd64, arm64, armv7, armv6, armv5, 386, s390x, and the Docker image.

**Full diff:** https://github.com/ImSoheilPx/pxpanel/compare/v1.0.24...v1.0.25
