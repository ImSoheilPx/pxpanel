# Changelog

## 1.0.30

- The MTProto client secret is stored as exactly 32 hex characters — the form @MTProxybot accepts for proxy registration. The Credentials tab shows that value and it can be pasted straight into the bot. The share link and the serving core derive the `ee`-prefixed FakeTLS form from it automatically; pasting a value that carries the `ee` prefix keeps the 32-hex identity and the panel never regenerates a secret you provided.
- Version bumped to 1.0.30.

## 1.0.29

- MTProto client secrets are now stored as the full FakeTLS blob (`ee` + middle + fronting domain) — the value shown in the client's Credentials tab is exactly what the share link and the serving core use. Pasting a bare 32-hex middle or an `ee`-prefixed value keeps the middle verbatim (the fronting domain follows the inbound's FakeTLS domain setting); the panel never silently regenerates a secret you provided, and an unparseable value is rejected with a clear error instead of being replaced.
- Version bumped to 1.0.29.

## 1.0.27

- GitHub release notes are now a short summary; historical release pages were rewritten to match.
- MTProto and MTProto-WEB secrets are generated as exactly 32 hex characters, the form @MTProxybot accepts for proxy registration. Legacy FakeTLS-blob secrets are normalized to their 32-hex middle automatically; the serving core and share links derive the FakeTLS blob from it.
- Fixed SSH client traffic being double-counted (the client row read ~1.7x the inbound's traffic): the relay's own byte counters are no longer folded in on top of Xray's per-user counters for the same stream.
- Ported the applicable parts of the upstream v3.12.0 changeset (see the release page).
- Version bumped to 1.0.27.

## 1.0.26

- Removed the MTProto-C protocol from the panel entirely: the protocol picker, its inbound form, its Core Settings card, the share-link path, the telemt sidecar plane and its traffic rollup. Existing MTProto-C inbounds are cleaned up on upgrade. The Telegram proxies are now MTProto-WEB (recommended) and MTProto (mtg).
- Fixed MTProto (mtg) inbounds never starting when a client secret was carried over from another plane: a bare 32-hex secret silently dropped the whole inbound from the desired-sidecar set, leaving the core "Stopped" with restarts doing nothing. Client secrets are now healed into the canonical FakeTLS form on every client add/update, and the reconcile job self-heals and persists existing inbounds - no action required on upgrade.
- Client secrets edited through the client form are now normalized on save (the inbound save path already did this; the client path was the gap).
- Bilingual Telegram proxy guides updated for the removal and the current recommended setup.
- GitHub release titles are now the bare version number; historical titles were normalized.
- Version bumped to 1.0.26.

## 1.0.25

- Fixed the "dd/ee transports don't connect" report with a live-verified root cause: the mtproto-c share links carried the client's BARE secret, i.e. a classic-format link — accepted while Classic was enabled, refused as an unknown transport the moment Classic was turned off. The link builder now derives the secret from the client's transport modes: `ee`+FakeTLS domain when enabled (preferred), `dd` when secure is enabled, bare only for classic — one link per enabled mode, matching the core's own link output.
- Sponsored section on the original MTProto (mtg plane) verified live: the inbound-level tag is stored per the mtg-multi secrets contract and the section renders the same middle-proxy warning as MTProto-C.
- MTProto-WEB verified live: relay startup, the Maintenance mask page for unauthenticated visitors and the HMAC-gated bridge page (the capability derivation confirmed against the running relay).
- New bilingual setup/testing guides for all three Telegram protocols (docs/telegram-proxy-guide.en.md and .fa.md), written from the verified live procedures — including the stale-classic-link pitfall, the @MTProxybot registration flow and the troubleshooting checklist.
- Version bumped to 1.0.25.

## 1.0.24

- Telegram proxy diagnostics, verified against the live deployment with a real MTProto client (telethon): the proxy pipeline itself is sound — a full MTProto key exchange through the tunnel succeeds in direct mode.
- Root cause of the reported "sponsored proxies don't work": the @MTProxybot ad tag must be issued for the SAME server (the bot connects to the running proxy to verify it). With a tag on, the core runs in middle-proxy mode — clients are routed through Telegram's middle proxies — and an unregistered/mismatched tag leaves the proxy unreachable for every client. The Sponsored section now shows a prominent warning Alert (mtproto-c and mtproto forms), the field hint carries the registration requirement, and both texts are localized in all 14 languages.
- Core Settings: fixed the raw-key card names (pages.core.coreNames.ipsec and the new mtproto-c / mtproto-web rows) — the derived IPsec card and the v1.0.22 protocol cores now have localized names in every locale.
- Version bumped to 1.0.24.

## 1.0.23

- Tooltips now always follow the panel's display language: fixed the v1.0.22 locale regression where English panels rendered Persian hints (and Persian panels English labels) for the new-protocol fields, and rebuilt every affected hint with purpose, example values and suggested settings (the same depth as the xray Address tooltip), across all 14 locales.
- New inbound forms pre-fill the sidecar protocols' effective defaults: SSH (keepalive, session caps, login grace, banner), MTProto-C (FakeTLS on, camouflage domain, sponsored section) and MTProto-WEB (https carrier, 4096 sessions, "Maintenance" mask title, freshly generated plain secret) — every knob starts at the value the engine actually uses.
- MTProto (v3 mtg plane): sponsored channels arrive here too. A new inbound-level "Sponsored channel" section (the @MTProxybot ad tag) acts as the default tag for every client of the inbound without one; per-client tags keep priority, a disabled switch never mints tags, and malformed tags are dropped before they can make mtg reject the secrets file.
- Version bumped to 1.0.23.

## 1.0.22

- New protocol: MTProto WEB — Telegram's WEB proxy type (Telegram Desktop 7.1+ / current mobile apps): MTProto carried inside an ordinary HTTPS site via the WebView bridge and the panel's in-binary relay (shared-frame multiplexing over HTTPS or WebSocket carriers, per the tproxy-v1 wire contract), dialing the panel's own MTProto listener as backend.
- MTProto: sponsored-channel section — global ad tag (from @MTProxybot, with use_middle_proxy routing) and per-client tag overrides.
- SSH Gateway: new inbound settings — keep-alive interval/count, per-connection session limit, idle timeout, login grace time and a pre-auth banner.
- Core Settings: bulk operations with per-row checkboxes (install/restart/stop/uninstall the selection), fixed the provisioning console rendering empty step text, and mobile-responsive layout.
- Inbound Information / Edit Client modals: responsive layout fixes; VPN Outbounds section removed (the underlying outbound drivers stay available to the protocols).

## 1.0.21

- MTProto-C is now a first-class protocol: it appears in the inbound protocol picker (with its own transport fields — Classic / Secure (dd) / FakeTLS (ee), camouflage domain and per-inbound user limit), in client multi-inbound selection, in the VPN row badge/actions and in the settings toast plumbing. The legacy v3 mtg sidecar plane keeps its separate `mtproto` core row; both share one telemt daemon.
- Client → Attached inbounds now lists SSH Gateway and MTProto-C inbounds like every other protocol (multi-select whitelist extended).
- Core stop is now real and stays stopped: a manual stop latches the core so inbound/client saves, the traffic tick's data-plane reconcile (WireGuard-C / AmneziaWG / GRE re-plumb) and the Xray restart scheduler cannot silently undo it. A green Start button appears for stopped cores; explicit Restart / Restart-all clears the latch.
- Stop/Start are logged ("core X: stop requested by operator" / "core X: stopped") so the core's own log shows the action; the SSH gateway log now also shows manual holds and listener rebinding.
- Core Settings logs open in the panel's standard log viewer: line-count and level filters, auto-update, download, parsed timestamp/level/service rendering (same look as the panel Logs page) instead of a raw text dump.
- Version bumped to 1.0.21.

## 1.0.2

- Inbound form unification: VPN protocols are now configured inside the standard Add/Modify Inbound dialog (same tabs and Basics fields, per-field tooltips); the separate VPN dialog was removed and the protocol picker no longer shows a group-sentinel item.
- Inbound row actions for VPN protocols now match the native set exactly: Inbound Information, Export Inbound, Reset Traffic, Clone, Delete; bulk delete now settles VPN accounts and the reseller ledger per inbound; VPN inbound clones re-allocate fresh address ranges.
- Routing: panel xray routing rules now apply to all VPN protocol traffic (single nftables steering registry; OpenVPN/OpenConnect registered; SSH hostname passthrough pinned by tests). MTProto egresses directly by protocol design.
- Core Settings redesigned to the standard page structure with localized status tags, per-core Install buttons and tooltips; daemons installed by previous releases (legacy /opt/pxpanel and /usr/libexec/pxpanel-* layouts) are detected and adopted automatically.
- CI hardening: fixed go-test/race/golangci/codegen/govulncheck failures (ctl test deadlock, migration model sync, nil-hook guards, Go toolchain 1.27.4, regenerated API schemas); frontend lint (34) and locale parity issues resolved.
- Tooltips added across Admins, Resellers, VPN Outbounds and Core Settings.

## 1.0.1

- VPN Protocols page merged into the Inbounds page (unified list, vpn-specific row actions, add-inbound flow); the separate page and menu entry were removed.
- Panel xray routing rules now apply to VPN protocol traffic: fixed nftables steering regeneration dropping other protocols' TPROXY rules; OpenVPN and OpenConnect registered; SSH hostname passthrough verified and pinned by tests. MTProto (mtg sidecar) egresses directly and cannot ride xray routing — documented.
- Resellers/Admins/VPN Outbounds page boxes now match the Inbounds page spacing.
- Release assets are published as stable releases (no longer pre-release).
- Dependency updates: antd 6.7.2, swagger-ui-react 5.36.0, @tanstack/react-query(+devtools) 5.108.4, oxfmt 0.80.0, Jipok/wgctrl-go 1.3.1; locale parity restored across all 14 locales; frontend lint issues fixed.

## 1.0.0

- Linux-only release (amd64/arm64/armv7/armv6/386/armv5/s390x) + Docker; Windows packaging removed because the VPN protocol stack is Linux-only.

Initial release.

- PxPanel: all-in-one Xray management panel with a modern multi-language web UI.
- Multi-protocol Xray management plus extended VPN protocols: PPTP, L2TP RAW,
  L2TP/IPsec, OpenVPN, OpenConnect, SSTP, IKEv2, WireGuard C, AmneziaWG, GRE,
  MTProto, SSH.
- Reseller system, multi-admin support and core settings management.
- Multi-node orchestration, subscription server, REST API with scoped tokens and
  in-panel API docs.
- SQLite and PostgreSQL backends, fail2ban IP-limit enforcement, SSL certificate
  automation, Telegram/Discord/WeChat notification bots.
- `pxpanel` CLI, systemd/OpenRC services, Docker image and musl release builds
  for 7 architectures.
