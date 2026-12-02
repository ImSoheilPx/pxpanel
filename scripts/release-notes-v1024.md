# pxpanel v1.0.24

![Version](https://img.shields.io/badge/version-1.0.24-blue) ![Stable](https://img.shields.io/badge/release-stable-brightgreen) ![CI](https://img.shields.io/badge/CI-12%2F12%20%E2%9C%93-brightgreen) ![CodeQL](https://img.shields.io/badge/CodeQL-passed-brightgreen) ![E2E](https://img.shields.io/badge/real--client%20E2E-passed-success) ![Locales](https://img.shields.io/badge/locales-14-blueviolet) ![Tests](https://img.shields.io/badge/frontend%20tests-2284%20%E2%9C%93-success)

> 📣 **Sponsored-mode diagnosis (verified live with a real MTProto client)** · 🏷️ **Core-name keys fixed** — one focused reliability cycle.

---

## 📣 Telegram sponsored proxies: root cause found, verified on a live server

A full diagnostic ran against the live panel — including a **real MTProto client** (telethon) performing a complete key exchange *through the tunnel*:

- ✅ **The proxy pipeline is sound**: in direct mode a real client completes the MTProto handshake through the panel's MTProto-C sidecar to Telegram's DCs.
- ⚠️ **Why a sponsored-tag proxy "doesn't work"**: the @MTProxybot tag must be **issued for the same server** — the bot connects to the *running proxy* to verify it before issuing the tag. With a tag on, the core switches to **middle-proxy mode** (clients are routed through Telegram's middle proxies); an unregistered or copied tag leaves the proxy unreachable for every client.
- **Fix shipped in the product**: the Sponsored section (MTProto-C and MTProto forms) now shows a prominent warning Alert the moment the switch goes on, and the field hint carries the registration requirement — in all 14 languages.

> **How to use sponsored channels correctly:** keep the proxy in direct mode → register it with [@MTProxybot](https://t.me/MTProxybot) (`/newproxy`) → paste the issued tag into the Sponsored section → test with a real client immediately.

## 🏷️ Core Settings: card names no longer render as raw keys

The derived **IPsec (charon)** card and the **MTProto-C / MTProto-Web** cores displayed `pages.core.coreNames.*` instead of their names. Localized names were added to every locale.

## 🧪 Quality gates

- Frontend: **2284/2284** vitest tests (262 files, browser mode included), `tsc` clean, oxlint/oxfmt clean.
- Backend: vet / gofumpt / golangci-lint **0 issues**; config version tests green.
- Live verification: panel API–driven inbound updates, sidecar reconcile and a real-client tunnel round trip — all green on the production server before this release.

---

## 📦 Install / Upgrade

```bash
# fresh install
bash <(curl -Ls https://raw.githubusercontent.com/ImSoheilPx/pxpanel/v1.0.24/install.sh)

# upgrade an existing install: menu → update, or
pxpanel update
```

Assets: `pxpanel-linux-<arch>.tar.gz` (+ `.sha256`) for amd64, arm64, armv7, armv6, armv5, 386, s390x, and the Docker image.

**Full diff:** https://github.com/ImSoheilPx/pxpanel/compare/v1.0.23...v1.0.24
