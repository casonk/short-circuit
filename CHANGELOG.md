# CHANGELOG.md — short-circuit

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Changed
- Re-render three architecture PNGs that PlantUML had clipped at 4096 px.
- CI: jobs are skipped when a change cannot affect them (rules in `ci.yml`).
- Publish the roaming plan as one atomic generation directory. `render_roaming_policy.py render` now writes
  `roaming-plan.json` and `roaming-plan.md` into a private staging directory beside the output and renames it
  into place, so a power loss or error between the two files can no longer leave a lone file that blocks a
  re-render; the output directory either does not exist or holds the complete pair. The output path must not
  already exist (empty directories are refused too). A staging directory a crash leaves behind is removed by
  the next render of that output once it is an hour old, and only when it is an owner-only directory holding
  at most the two plan files.
- Run the test suite from a private temp directory under the user cache when the
  default temp directory is group- or world-writable. The mesh, roaming policy and
  access-bundle renderers reject such an ancestor, so 18 tests failed locally
  under `/tmp` while hosted CI passed.


- Add `scripts/prepare_listen_port_change.py`, the non-root prepare step for a
  listen-port change: candidate server configs, client `Endpoint` rewrites with
  backups, and QR re-export, all on git-ignored local files.
- Add the `Private :: Do Not Upload` classifier so PyPI rejects an upload of this
  distribution; the repository is not published as a package.

## [Unreleased]

### Fixed

- Public IPv4 lookups in the edge preflight and installer now bind to the
  IPv4 main-table default interface, avoiding false endpoint warnings and
  VPN-exit autofill when a policy-routed VPN owns the default egress.
- `setup_wireguard.sh` no longer orders `dnsmasq` after `wg-quick@<if>`. The
  drop-in keeps `Wants=` but drops `After=`: `dnsmasq` starts before
  `nss-lookup.target` and `wg-quick@` starts after it, so the old ordering
  formed a cycle that systemd broke on every boot by deleting the
  `nss-lookup.target` start job. `bind-dynamic` already lets `dnsmasq` start
  before the tunnel exists. Re-run the installer, or remove the `After=` line
  from `/etc/systemd/system/dnsmasq.service.d/short-circuit-wireguard.conf`.

### Added

- `scripts/guarded_wireguard_rollout.sh --public-zone ZONE`: listen-port changes
  now go through the rollback guard. The new UDP port is opened in the named
  firewalld zone before the listener moves, the old port is removed only after a
  required peer completes a fresh handshake, and a rollback removes the new port
  again if the rollout added it. No firewalld reload is issued.
- WireGuard edge preflight supports `--lan-interface` so NordVPN/default-route changes do not hide the physical router-forward target.
- `scripts/check_wireguard_edge.sh`: read-only preflight for detecting stale router-forward targets before remote WireGuard work.
- `--arm-guard` can recreate the timestamped rollback timer for an already-applied pending WireGuard rollout.
- Guarded WireGuard rollback timer units now include the apply epoch so stale transient timers cannot block a later corrected rollout.
- Guarded WireGuard rollout state now archives completed or rolled-back metadata before starting the next apply, so a manual rollback does not block a corrected rollout.
- `scripts/guarded_wireguard_rollout.sh`: apply reviewed WireGuard
  candidate configs with root-owned rollback state, a 30-minute systemd guard,
  fresh-peer-handshake verification, and immediate restore when `wg-quick`
  rejects the candidate.
- Initial repository created from WireGuard tooling abstracted out of
  `snowbridge`.
- `scripts/setup_wireguard.sh`: generalized WireGuard installer supporting
  `wireguard-public-vpn` and `wireguard-lan-vpn` profiles, auto key generation,
  split-DNS helper installation, firewalld integration, and client QR export.
- `config/wireguard/`: generic server and client peer config templates for both
  profiles.
- `docs/setup-guide.md`: step-by-step WireGuard setup walkthrough.
- `docs/access-modes.md`: SMB, HTTPS, and SSH access patterns through the
  WireGuard tunnel.
- Render-only, owner-only temporary macOS hub declarations with fresh per-node
  keys, private-underlay validation, narrow `/32` routes, 31-day expiry,
  duplicate-key rejection, generation-scoped artifacts, and manual handback
  fencing.
- Schema-v2 recovery declarations that keep WireGuard independent from Nord:
  per-leaf direct or Nord-Meshnet-carried hub endpoints, optional peer transit,
  explicit allowlisted NordVPN egress intent, public IPv4 DNS selection, and a
  mandatory IPv6 block until routed IPv6 is supported. Schema-v1 declarations
  remain readable through warning-backed, in-memory normalization only.
  Peer transit and NordVPN egress are mutually exclusive in the current
  fail-closed policy.
- An owner-only renderer plus isolated Linux/rootful-Podman NordLynx egress
  image contract. Active validation and rendering require the authoritative
  WireGuard declaration via `--mesh-config` and bind the generation, cutover
  epoch, expiry, canonical-document SHA-256, Linux gateway, interface, public
  DNS, and exact authorized leaf IDs and `/32`s.
- Three inert Quadlets plus a persistent host guard, container-bound preferred-
  route lifecycle, `wg-quick` dependency drop-in, mesh-binding record, staged
  build context, expiry stop/timer, and fixed root-owned install map. The
  complete staging set is 15 artifacts, including a C token-login helper. Hard
  preflight assertions cover native Linux, rootful Podman 5.8+, `/dev/net/tun`,
  IPv4 forwarding,
  non-strict reverse-path filtering, and exact equality between all bound leaf
  public-key→`/32` pairs and the runtime WireGuard peer map. Rendering installs
  or activates none of them.
- A NordVPN 5.2.0 image contract with pinned amd64/arm64 `.deb` SHA-256 values,
  file-mounted secret tokens, exact authorized leaf `/32` sources, default-deny
  forwarding, Nord-only NAT, namespace-local IPv4 forwarding, IPv6
  disable/drop, and no CRUD leadership. The Linux gateway boundary is not a
  persistent leaf-side kill switch; teardown of a leaf WireGuard interface can
  restore its ordinary WAN path, so live end-to-end no-fallback testing remains
  an explicit native-Linux and leaf integration gate.
- Interface-wide IPv4 and IPv6 terminal prohibit rules that remain effective
  after an nftables flush, plus an IPv4 terminal prohibit route and exact-source
  lookup/prohibit pairs. The preferred route unit is bound to both the healthy
  Nord container and systemd `wg-quick@` lifecycle.
- A fixed managed `wg-quick` drop-in that requires/verifies the persistent
  guard, wants the route service, hard-requires/orders itself after the expiry
  timer, and checks the complete WireGuard peer map in `ExecStartPost`. Raw
  `wg-quick`/`wg setconf` activation is unsupported; generation cutover
  atomically replaces the drop-in and masks/stops the prior generation before
  explicit guard decommission.
- A content-pinned Nord package download and bounded C PTY broker that executes
  `nordvpn login --token` without a positional credential, waits for the exact
  prompt and disabled terminal echo, and only then disables dumps, reads the
  root-only secret, forwards/wipes it, and suppresses all child output.
- Container regressions for a delayed-echo hostile CLI and for the exact prompt
  and no-echo state of the pinned real NordVPN 5.2.0 package.
- Runtime expiry enforcement for bound egress generations: a UTC startup gate
  rejects expired guard installation/verification, while a persistent systemd
  timer bound to/part of `wg-quick@` stops WireGuard at the exact `expires_at`
  deadline. WireGuard requires/orders after the timer; the timer has no reverse
  ordering edge. Route teardown follows the WireGuard binding and terminal
  protection remains.
- Portfolio governance baseline: `AGENTS.md`, `LESSONSLEARNED.md`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `.editorconfig`,
  `.pre-commit-config.yaml`, and GitHub templates.
