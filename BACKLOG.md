# BACKLOG.md

Portfolio backlog for this repository. Pending items are candidates for execution —
manually or via crew-chief. Entries sourced from archility audit are tagged
`[archility:YYYY-MM-DD]`; manual entries use `[manual:YYYY-MM-DD]`.

The archility twice-weekly job populates this file automatically via `archility audit --write-backlog`.
To execute a backlog item with crew-chief: `crew-chief agent "Work on item: <item text>"`.
Mark items `[x]` when complete and move them to Done.

## Pending

- [ ] [manual:2026-10-15] **Ask GitHub Support to purge pre-rewrite commits** — this
  repository's published history was rewritten (most recently on 2026-10-15,
  to remove per-commit AI attribution trailers). GitHub keeps serving the old
  commits to anyone with a hash, and through the read-only `refs/pull/*` refs
  of earlier pull requests, until Support garbage-collects them. The request
  is filed once for the whole portfolio from traction-control's backlog; mark
  this done when an old hash returns 404 here. Never push an old clone's
  history back.
  **Requires human:** file the GitHub Support request (contacts a third party).

- [ ] [manual:2026-10-11] **Ask GitHub Support to purge pre-rewrite history** — `main`
  was rewritten on 2026-10-11 to remove a home public IPv4 address and a live WireGuard listen port from
  every commit. GitHub still serves the old commits to anyone who has a hash,
  and through the read-only `refs/pull/*` refs of earlier pull requests, until
  Support removes them. Open a ticket at <https://support.github.com/request>
  ("remove sensitive data"): name this repository, give the old and new `main`
  hashes, and ask for the unreachable commits to be garbage-collected, cached
  views cleared, and the affected pull-request refs and diffs removed. The
  hashes are recorded locally, outside git, in
  `~/.local/share/portfolio-backups/history-rewrite-20261011/` on the Fedora
  desktop; do not paste them or the removed values into a public issue. After
  Support confirms, check that an old hash returns 404, then delete the local
  pre-rewrite bundles. Every other clone must re-clone or hard-reset to
  `origin/main` and must not push its old history back.
  **Requires human:** file the GitHub Support ticket and, once confirmed, delete the local bundles.

- [ ] [manual:2026-10-10] Build and independently test a supported double-VPN
  topology for a macOS WireGuard client without concurrently composing macOS
  Network Extension VPNs. Prefer a separately managed Linux router/VM that
  carries the encrypted WireGuard UDP transport through NordVPN, while the
  remote WireGuard gateway retains its own NordVPN egress. Keep relay ingress
  loopback-only, allow only the reviewed UDP endpoint through the relay,
  fail closed if either Nord layer disappears, and test handshake, DNS, IPv4,
  IPv6 non-fallback, external egress, restart, and teardown before promotion.
  **Requires human:** a Linux router or VM, a macOS client and a NordVPN account to build and test on live networks.
- [ ] [manual:2026-08-09] Provision and independently test one stable
  public/direct or opaque UDP relay endpoint plus Air's supervised outbound
  relay client before promoting the roaming policy from `audit-only` to
  `required`; test the same imported iPhone profile on trusted Wi-Fi, isolated
  Wi-Fi, unrelated external Wi-Fi, cellular, relay outage, and return. Prove
  default-deny ingress exposes only the reviewed WireGuard UDP port, keeps
  relay management on a separately protected path, and states the required
  Internet/outbound-UDP boundary explicitly.
  **Requires human:** a relay endpoint (account and money), ingress changes and tests from real networks.
- [ ] [manual:2026-08-09] Move private router automation into a private-first
  repository only after removing embedded credentials, encrypting/ignoring raw
  snapshots, enforcing owner-only permissions, and adding redacted fixtures,
  readback, rollback, and no-network dry-run tests.
  **Requires human:** an owner decision and a new private repository; the router code is not in this one.

## In Progress

## Done

- [x] [manual:2026-08-09] Regenerate and inspect both architecture PNG/SVG
  pairs when the shared PlantUML/draw.io render binaries are installed; the
  editable sources contain the roaming-policy change but exports are stale.
  Done: the exports were already refreshed after the roaming change (a fresh PlantUML render has the same
  text as the committed SVG). The PlantUML PNGs, however, were clipped at 4096 px; the three clipped ones
  are re-rendered with `PLANTUML_LIMIT_SIZE=16384`.
- [x] [manual:2026-12-23] **Run CI jobs only when relevant files change.** Jobs are skipped when a change cannot affect them (rules in `ci.yml`).
- [x] [manual:2026-08-09] Publish the roaming plan's JSON/Markdown pair with an atomic generation-directory commit and safe orphan-staging recovery (2026-10-31): both files are staged privately and the directory is renamed into place; stale staging directories are removed conservatively on the next render.

- [x] [manual:2026-10-23] **Edge check compares the endpoint against the NordVPN exit** —
  added shared interface-bound public IPv4 detection for the read-only edge
  check and setup endpoint autofill. Both bind curl to the IPv4 main-table
  default interface; the preflight reports which interface supplied the
  comparison address.

- [x] [manual:2026-08-27] Added the multi-service-peer access-bundle renderer.
  It binds the current client and one temporary peer to the active mesh, then
  renders one replacement iOS profile with one or more canonical peers on
  disjoint exact `/32` routes. It never enables transit, a default route, or
  application-writer selection.
