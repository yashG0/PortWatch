<div align="center">

<img src="src/icons/scalable/apps/me.yashgaurkar.PortWatch.svg" width="112" height="112" alt="PortWatch logo" />

# PortWatch

**See what is holding your port, and free it safely.**

A native Linux TCP port and process inspector built with **Rust**, **GTK4**, and **libadwaita** — paired with a PolicyKit-isolated CLI sharing the same headless core.

[![Version](https://img.shields.io/badge/version-1.3.0-2ec27e?style=flat-square)](Cargo.toml)
[![Rust](https://img.shields.io/badge/Rust-2021-000000?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![GTK4](https://img.shields.io/badge/GTK4-4.14%2B-4A86CF?style=flat-square&logo=gtk&logoColor=white)](https://gtk.org)
[![libadwaita](https://img.shields.io/badge/libadwaita-1.6%2B-3584E4?style=flat-square&logo=gnome&logoColor=white)](https://gnome.pages.gitlab.gnome.org/libadwaita/)
[![Linux](https://img.shields.io/badge/Linux-5.3%2B-FCC624?style=flat-square&logo=linux&logoColor=black)](https://kernel.org)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue?style=flat-square)](COPYING)

[Features](#features) · [Architecture](#architecture) · [Installation](#installation) · [CLI Usage](#cli-usage) · [Security](#security-model) · [Development](#development)

</div>

---

## Why PortWatch?

Every backend developer eventually hits `Address already in use (os error 98)` and reaches for `ss -ltnp | grep 8000` or `lsof -i :5432`.

PortWatch replaces that terminal ritual with a fast, unprivileged GNOME app and scriptable CLI that show **which project folder or `systemd` unit owns each listening TCP port** — and let you stop processes safely without PID-reuse race conditions or running the GUI as root.

---

## Features

### Native Desktop App (GTK4 + libadwaita)
- **Clear Ownership Separation** — Splits listeners into **Your processes** and **System** groups (`AdwPreferencesGroup`), automatically hiding empty groups and applying filters and search to both.
- **Smart Dual-Stack Merging** — Merges IPv4/IPv6 rows only when port, owner PIDs, and exposure scope all match (or port, UID, and scope for unreadable system listeners — without assuming a single process). Every endpoint and inode stays visible in the inspector.
- **Scannable List Layout** — Right-aligned fixed-width numeric port prefix, plain-text process title (`use_markup(false)`), and a single-line subtitle showing the `systemd` unit or project folder name.
- **Focused Process Inspector** — Hero header with native-accent `:port` pill, process name, and always-visible **Open in Browser** (for loopback and all-interface ports), **Stop Process**, and **Force Kill** pill buttons right at the top; compact details card with copy buttons for PID, folder, executable, and command line; long launch arguments/executable paths and socket endpoints/inodes/UIDs tucked inside collapsed `AdwExpanderRow` sections.
- **Clean Chrome, Theme & Live States** — Single refresh button in the header bar, **Auto-refresh** (2s, non-blocking) in the main menu, **Preferences → Appearance** visual theme cards (`System` / `Light` / `Dark`) following your native GNOME accent color, `All` / `Exposed` / `Local` filters with tooltips, and `AdwStatusPage` views for empty results and scan errors.
- **Graceful Polkit Elevation** — Click **Show System Processes** to inspect system listeners via `pkexec`. Canceling the prompt keeps your current list intact with a single non-intrusive toast.

### Headless Core & CLI (`portwatch-core` + `portwatch-cli`)
- **Direct `/proc` Scanning** — Parses `/proc/net/tcp` and `/proc/net/tcp6` (`TCP_LISTEN` state `0A`) and maps every socket inode to **all** PIDs holding it via `/proc/<pid>/fd/*` (including forked children and shared sockets).
- **Accurate `systemd` Unit Detection** — Extracts the deepest non-`user@*` `.service` from `/proc/<pid>/cgroup` so desktop/user processes aren't mislabeled as `user@1000.service`.
- **Ambiguity-Safe `kill --port`** — Refuses to signal if more than one distinct PID matches a port (including shared socket inodes) and lists every matching PID so you can target the right one explicitly.
- **JSON Output** — `portwatch-cli list --json` outputs structured snapshots for scripts and the GUI's privileged helper bridge.

---

## Architecture

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel (/proc & Syscalls)"]
        ProcNet["/proc/net/tcp & tcp6\nlocal addr · state 0A · uid · inode"]
        ProcPid["/proc/<pid>/*\nfd · comm · cmdline · exe · cwd · stat · cgroup"]
        Pidfd["pidfd_open + pidfd_send_signal\nverified start_time & inode · SIGTERM / SIGKILL"]
    end

    subgraph Core["portwatch-core (headless Rust library)"]
        Parser["TCP4/TCP6 Parser"]
        Mapper["Multi-PID Inode Mapper & Scope Classifier"]
        Guard["Guard (live cgroup unit) & pidfd Dispatcher"]
    end

    subgraph Frontends["Frontends"]
        CLI["portwatch-cli\nlist [--json] · --port <PORT> · kill"]
        GUI["portwatch (unprivileged GTK4 + libadwaita)\nYour processes / System · Inspector"]
    end

    ProcNet --> Parser
    ProcPid --> Mapper
    Parser --> Mapper
    Mapper --> Guard
    Guard --> Pidfd
    Guard --> CLI
    Guard --> GUI
    GUI -.->|"pkexec (pid, start-time, inode)"| CLI
```

---

## Security Model

| Guarantee | Implementation |
| :--- | :--- |
| **Unprivileged GUI** | The desktop app never runs as root. Only `portwatch-cli` is elevated through PolicyKit (`me.yashgaurkar.portwatch.policy`). |
| **No Port Re-Resolution on Privileged Kill** | The GUI passes `pid`, `--start-time`, and `--inode` directly to `pkexec portwatch-cli kill`; the CLI verifies all three post-`pidfd_open`. |
| **Zero-Race Signaling** | Uses Linux `pidfd_open` + `pidfd_send_signal` and polls `pidfd` until exit confirmation so a recycled PID is never signaled. |
| **Live Guard Verification** | Refuses PID `<= 1`, PortWatch itself, kernel threads (`PF_KTHREAD`), and critical units (`dbus`, `dbus-broker`, `systemd-logind`, display managers) derived **inside the guard** from `/proc/<pid>/cgroup`. |
| **Explicit Confirmation** | Stop/Force Kill actions live only inside the inspector (no quick-kill X on list rows), show unit restart warnings, and require typing the port for cross-user targets. |

---

## Installation

### Prebuilt v1.3.0 Packages

| Target | Package | Size | Notes |
| :--- | :--- | ---: | :--- |
| **Headless Servers / CLI-only** | `portwatch-cli-1.3.0-x86_64-linux` | `~468K` | Zero GTK/display dependencies (`libc` + `libgcc_s` only) |
| **Desktop (Portable)** | `PortWatch-1.3.0-x86_64.AppImage` | `~1.6M` | Full host `/proc` access; uses system GTK4 & libadwaita |
| **Desktop (Flatpak)** | `PortWatch-1.3.0-x86_64.flatpak` | `~660K` | Uses `org.gnome.Platform//51` *(sandboxed — see [caveats](#requirements--limitations))* |

```bash
# Headless server / CLI-only
sudo install -m 755 portwatch-cli-1.3.0-x86_64-linux /usr/local/bin/portwatch-cli

# AppImage
chmod +x PortWatch-1.3.0-x86_64.AppImage
./PortWatch-1.3.0-x86_64.AppImage

# Flatpak
flatpak install --user ./PortWatch-1.3.0-x86_64.flatpak
flatpak run me.yashgaurkar.PortWatch
```

### Build CLI-Only from Source (No GTK Required)

```bash
cargo build --release -p portwatch-cli
sudo install -m 755 target/release/portwatch-cli /usr/local/bin/portwatch-cli
```

### Build Full Desktop App from Source (Meson)

#### Prerequisites

| Distribution | Command |
| :--- | :--- |
| **Arch / CachyOS** | `sudo pacman -S --needed base-devel rust meson ninja pkgconf gtk4 libadwaita polkit desktop-file-utils appstream` |
| **Fedora** | `sudo dnf install gcc rust cargo meson ninja-build pkg-config gtk4-devel libadwaita-devel polkit desktop-file-utils libappstream-glib` |
| **Ubuntu / Debian** | `sudo apt install build-essential rustc cargo meson ninja-build pkg-config libgtk-4-dev libadwaita-1-dev policykit-1 desktop-file-utils appstream` |

### Build & Install (Meson)

```bash
meson setup _build --prefix=/usr
meson compile -C _build
sudo meson install -C _build
```

Verify and launch:

```bash
which portwatch portwatch-cli
portwatch
```

> **GNOME Builder:** Open the repository using the **Host** build configuration and press **Ctrl+F5**.

---

## CLI Usage

| Command | Description |
| :--- | :--- |
| `portwatch-cli [list]` | List all listening TCP4/TCP6 sockets (one row per owning PID) |
| `portwatch-cli list --json` | Emit structured JSON snapshot |
| `portwatch-cli --port <PORT> [--json]` | Filter listeners by TCP port |
| `portwatch-cli kill --port <PORT> [--force]` | Terminate a uniquely matched listener (refuses and lists PIDs if >1 matches) |
| `portwatch-cli kill <PID> [--force]` | Terminate `<PID>` using `pidfd`, `start_time`, and live cgroup guards |
| `portwatch-cli kill <PID> --start-time <TICKS> --inode <INODE> [--force]` | Verify exact process identity and socket inode without re-resolving by port |

---

## Project Layout

```text
portwatch/
├── Cargo.toml                  # Workspace manifest (v1.3.0)
├── meson.build                 # Meson build orchestrator (v1.3.0)
├── crates/
│   ├── core/                   # Headless /proc parser, multi-PID mapper, pidfd guards
│   │   ├── src/lib.rs
│   │   └── tests/fixtures/
│   └── cli/                    # CLI & PolicyKit helper binary (portwatch-cli)
│       ├── src/main.rs
│       ├── tests/identity_verification.rs
│       └── meson.build
├── src/                        # GTK4 + libadwaita desktop app
│   ├── main.rs
│   ├── application.rs
│   ├── window.rs
│   ├── window.ui
│   ├── portwatch.gresource.xml
│   └── icons/scalable/apps/me.yashgaurkar.PortWatch.svg
└── data/                       # .desktop file, Polkit policy, metainfo, hicolor icons
```

---

## Development

```bash
# Run all unit and integration tests (uses child processes & fake data only)
cargo test --workspace

# Lint and check formatting
cargo clippy --workspace --all-targets
cargo fmt --check
```

---

## Roadmap

- [x] **v0.1 – v0.4** — Core `/proc` parser, `pidfd` signaling, GTK4 UI, inspector, filters, auto-refresh
- [x] **v1.0 – v1.1.1** — Polkit isolation, JSON CLI, safety guards, unified Meson install
- [x] **v1.2.0** — Multi-PID inode tracking, strict identity-verified privileged kills, ambiguity-safe `kill --port`, deepest non-`user@*` unit guard, redesigned GTK4/libadwaita UI & new logo
- [x] **v1.3.0** — Inspector hero header with always-visible actions, collapsed command/executable details, visual **Preferences → Appearance** theme cards, native GNOME accent color support, and always-in-sync Meson `portwatch-cli` rebuilds
- [ ] **v1.4.0** — UDP listener support (`/proc/net/udp*`), Git-root grouping, optional desktop notifications

---

## Requirements & Limitations

- **Linux Kernel 5.3+** required for `pidfd_open` and `pidfd_send_signal`.
- **Network Namespaces** — `/proc/net/tcp*` reflects the host namespace; unexposed container ports are not listed unless published to the host.
- **Unprivileged Visibility** — Non-root scans only read process metadata for your UID; use **Show System Processes** (or `sudo portwatch-cli list`) to inspect system listeners.
- **Flatpak Sandbox** — Flatpak isolates PID/mount namespaces, so `/proc` inside the sandbox will not see host processes and `pkexec` cannot elevate host `portwatch-cli` directly without `flatpak-spawn --host`. Use the Meson install, AppImage, or standalone CLI binary for full host inspection.

---

## License

Licensed under the **GNU General Public License v3.0 or later** ([COPYING](COPYING)).
