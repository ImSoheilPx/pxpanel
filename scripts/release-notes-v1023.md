# pxpanel v1.0.23

![Version](https://img.shields.io/badge/version-1.0.23-blue) ![Stable](https://img.shields.io/badge/release-stable-brightgreen) ![CI](https://img.shields.io/badge/CI-12%2F12%20%E2%9C%93-brightgreen) ![CodeQL](https://img.shields.io/badge/CodeQL-passed-brightgreen) ![Locales](https://img.shields.io/badge/locales-14%20fixed-blueviolet) ![Tests](https://img.shields.io/badge/frontend%20tests-2284%20%E2%9C%93-success) ![Go](https://img.shields.io/badge/go%20tests-100%25-success)

> 🌐 **Localization** · 🎨 **UX defaults** · 📣 **MTProto sponsored** — three focused upgrades this cycle.

---

## 🌐 Tooltips now follow the panel's language — and teach

- **Fixed a v1.0.22 locale regression:** panels set to **English** were rendering some tooltips in **Persian** (and Persian panels showed English labels) for the new-protocol fields. Root cause: the locale sync script crossed the label/hint columns for `en-US` and `fa-IR`.
- All **19 affected field hints** were rebuilt to full guidance depth — what the field does, **example values**, and **suggested settings** (e.g. `keepalive interval` → *0 disables (OpenSSH default); 15–60 keeps NAT mappings alive, 30 suggested on mobile links*), the same quality as the xray Address tooltip.
- Applied across **all 14 locales**; a verification pass now asserts no Persian remains in `en-US` and no English remains in `fa-IR` labels.

## 🎨 New inbound forms start from real defaults

Creating an inbound for the sidecar protocols no longer shows a blank form — every field starts at the value the engine actually uses:

| Protocol | Pre-filled defaults |
|---|---|
| **SSH Gateway** | keepalive 0 (server default), session/idle caps 0, login grace **30s**, banner off |
| **MTProto-C** | **FakeTLS on**, camouflage domain `www.cloudflare.com`, sponsored section off |
| **MTProto-WEB** | `https` carrier, **4096** max sessions, `Maintenance` mask title, freshly generated plain secret |
| **MTProto (mtg)** | FakeTLS domain `www.cloudflare.com` (+ sponsored off) |

Every default mirrors the backend's absent-key fallbacks, so what you see is what the core does.

## 📣 Sponsored channels now cover the original MTProto (mtg plane)

- The v1.0.22 sponsored section was telemt (`mtproto-c`) only. It now exists on the **original `mtproto` inbound form** as well.
- The inbound-level **@MTProxybot ad tag acts as the default tag** for every client of that inbound without one:
  - a **per-client tag always wins** over the inbound default;
  - a **disabled switch mints nothing**;
  - **malformed tags are dropped** before they can make mtg reject the whole secrets file (a fail-safe the sidecar already had — now covered by tests).

## 🧪 Quality gates

- Frontend: **2284/2284** vitest tests, `tsc` clean, oxlint/oxfmt clean — incl. new tests for the default seeding and the mtg sponsored-default behavior.
- Backend: go test / vet / gofumpt / golangci-lint **0 issues**; new `InstanceFromInbound` sponsored-default tests (default applied, client wins, disabled mints nothing, malformed dropped, uppercase preserved).
- CI **12/12 green** + CodeQL + Release + Docker workflows.

---

## 📦 Install / Upgrade

```bash
# fresh install
bash <(curl -Ls https://raw.githubusercontent.com/ImSoheilPx/pxpanel/v1.0.23/install.sh)

# upgrade an existing install: menu → update, or
pxpanel update
```

Assets: `pxpanel-linux-<arch>.tar.gz` (+ `.sha256`) for amd64, arm64, armv7, armv6, armv5, 386, s390x, and the Docker image.

**Full diff:** https://github.com/ImSoheilPx/pxpanel/compare/v1.0.22...v1.0.23
