# Packaging Follow-Ups

Scratch notes on pending Debian and Arch packaging work (captured 2026-12-29).

## Already Done
- Added [packaging/bin/dahelp](bin/dahelp) and wired it into `debian/rules` and `arch/PKGBUILD` (`/usr/bin/dahelp`).
- Switched [dahelp.py](../dahelp.py) default DB to `$DAHELP_DB` → `${XDG_DATA_HOME:-~/.local/share}/dahelp/dahelp.db` and removed unused `from constants import framework_tool`.
- Moved `python3-yaml` to `Depends:` in `debian/control` and added `'python-yaml'` to `depends=()` in `arch/PKGBUILD`.
- Added `pacman` support to `cmd_toolchain()` (and updated the `libpcap` error hint) in [packaging/bin/daharness-rust](bin/daharness-rust).

---

## Debian: Optional Follow-Ups
Debian `dahelp` works as expected once the latest changes are pushed/pulled. Minor items left if you want them later:
- **Missing `dahelp(1)` man page:** add `packaging/man/dahelp.1` (and `.1.md` source); `debian/daharness.manpages` already globs `packaging/man/*.1`.
- **Missing `debian/changelog` entry:** bump changelog for `dahelp` packaging, `python3-yaml` moving to `Depends:`, and `daharness-rust` `pacman` support.
- **Standalone CLI vs. `@framework_tool`:** `dahelp.py` lives at the repo root (outside `ALLOWED_TOOL_ROOTS`). If you ever want models calling `dahelp` as a framework tool, add a thin wrapper under `utils/` or `auxiliaries/` instead of importing `constants` into `dahelp.py`.
- **`dahelp` DB hygiene later** (optional, not urgent at ~19k chunks / 83 MiB): `prefix = '2 3'`, `optimize` after `index`, `LIMIT` before `JOIN`/`snippet()`, and splitting >50k-char chunks.
- **Note on DB path:** `dahelp` stays per-user (`~/.local/share/dahelp/dahelp.db`, or `$DAHELP_DB`) rather than `/var/lib/daharness`, and `dalibrary/` + `reindex.sh` stay dev-only.

---

## Arch: Missing `pre_remove` / `post_remove` Hooks
`arch/daharness.install` currently defines only `post_install()` and `post_upgrade()`.

- **Sticky untracked `Cargo.lock` files on `pacman -R`:** `daharness-rust`'s `ensure_locks()` generates `/usr/share/daharness/rust/{scratch,pcap,brain}/Cargo.lock` at runtime. Because pacman didn't install them, `pacman -R daharness` leaves them behind with `warning: directory not empty`.
  - Fix option A: delete `/usr/share/daharness/rust/{scratch,pcap,brain}/Cargo.lock` in `pre_remove()` (runs before file removal, avoids the warning, and does **not** run on upgrades).
  - Fix option B: stop writing lockfiles into `/usr/share/daharness/rust/` (commit lockfiles or pass `--lockfile-path` into `$DAHARNESS_RUST_TARGET` on newer Cargo).
- **No `post_remove()` notice:** Arch has no `purge` phase — never delete `/var/lib/daharness`, `~/.local/share/dahelp`, or the `daharness` user/group in `post_remove()` (`backup=('etc/daharness/daharness.env')` already handles `.pacsave`). Consider a short `post_remove()` message listing what operator state and accounts remain.
- **Active systemd units on remove:** decide whether `pre_remove()` should stop active `daharness` / `daharness-kernel` units or leave service lifecycle to the operator per Arch convention.
- **Check `dahelp` on Arch rebuild:** remember to bump `pkgrel` when rebuilding the `.pkg.tar.zst`, and verify `/usr/bin/dahelp` + `python-yaml` + `daharness-rust toolchain` on Arch/CachyOS.
