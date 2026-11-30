# 🔌 PortWatch

![Rust](https://img.shields.io/badge/Rust-2021%2B-000000?logo=rust&logoColor=white)
![GTK4](https://img.shields.io/badge/GTK4-4.14%2B-4A86CF?logo=gtk&logoColor=white)
![libadwaita](https://img.shields.io/badge/libadwaita-1.6%2B-3584E4?logo=gnome&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Kernel%205.3%2B-FCC624?logo=linux&logoColor=black)
![Meson](https://img.shields.io/badge/Meson-Build-2C3E50?logo=meson&logoColor=white)
![Version](https://img.shields.io/badge/version-1.1.1-brightgreen)

**See what is holding your port, and free it safely.**

A local-first Linux port and process inspector built with **Rust**, **GTK4**, and **libadwaita**, paired with a PolicyKit-isolated CLI sharing the same headless core.

---

## 💡 Why PortWatch?

Every backend developer eventually hits `Address already in use (os error 98)` and runs `ss -ltnp | grep 8000` or `lsof -i :5432` just to see what is holding a port and kill it.

PortWatch turns that terminal ritual into a **fast, glanceable, native GNOME utility**—showing which project directory or `systemd` unit owns every listening TCP port and letting you terminate processes without PID-reuse race conditions or running the GUI as root.

---

## ✨ Key Features

- 🔍 **Direct `/proc` Inspection:** Parses `/proc/net/tcp` and `/proc/net/tcp6` (`TCP_LISTEN` state `0A`) and correlates socket inodes to `/proc/<pid>/fd/*` with zero external daemons.
- 📂 **Rich Developer Context:** Surfaces PID, full command line, executable path (`exe`), current working directory (`cwd`), parent process tree, kernel socket inode, and managing `systemd` unit (`/proc/<pid>/cgroup`).
- 🌐 **Bind-Scope Awareness & Filtering:** Clearly distinguishes safe `Local` loopback listeners (`127.0.0.0/8` / `::1`) from services exposed on `All Interfaces` (`0.0.0.0` / `::`) or specific LAN interfaces, with one-click filter pills (`All Sockets`, `Exposed`, `Local Loopback`) and live search.
- 🔐 **Polkit Privilege Isolation:** Keeps the GTK4 / libadwaita GUI completely unprivileged and elevates only `portwatch-cli` via PolicyKit (`me.yashgaurkar.portwatch.policy`) when inspecting or terminating system-owned sockets.
- ⏱️ **Non-Blocking Live Auto-Refresh:** Optional 2-second auto-refresh toggle backed by `gio::spawn_blocking` and socket-key diffing so background `/proc` scans never block the UI thread or interrupt focus.
- 🛡️ **Zero-Race Safe Termination (`pidfd` + Identity Guards):** Opens a Linux process file descriptor (`pidfd_open`), verifies `start_time` from `/proc/<pid>/stat` and kernel socket inode ownership, and delivers `SIGTERM` or `SIGKILL` via `pidfd_send_signal` with exit polling.
- 🚧 **Critical System & Cross-User Safety Guards:** Blocks termination of PID `<= 1`, PortWatch itself, kernel threads (`PF_KTHREAD`), and critical system daemons (`dbus`, `systemd-logind`, display managers), with typed-port confirmation for cross-user targets.
- 💻 **Headless Core + Scriptable CLI:** All `/proc` parsing, mapping, and `pidfd` signaling lives in `portwatch-core` with zero GTK dependencies, powering both the desktop UI and `portwatch-cli` (including structured `--json` output).

---

## 🏗️ Architecture

PortWatch enforces a strict boundary between low-level Linux `/proc` inspection, PolicyKit privilege elevation, and the native GTK4 desktop shell:

```mermaid
flowchart TB
    subgraph Kernel["🐧 Linux Kernel (/proc & Syscalls)"]
        ProcNet["/proc/net/tcp & tcp6\n(Local addr, state 0A, uid, inode)"]
        ProcPid["/proc/<pid>/fd/* & metadata\n(comm, cmdline, exe, cwd, stat, cgroup)"]
        Pidfd["pidfd_open + pidfd_send_signal\n(Verified start_time & inode, SIGTERM/SIGKILL)"]
    end

    subgraph Core["🦀 portwatch-core (Headless Rust Library)"]
        Parser["Endian-Safe TCP4/TCP6 Parser"]
        Mapper["Inode → PID Resolver & Scope Classifier"]
        Guard["Verified pidfd Signal Dispatcher & Safety Guards"]
    end

    subgraph Frontends["🖥️ Consumers"]
        CLI["⌨️ portwatch-cli\nlist [--json], --port <PORT>, kill (--port <PORT> | <PID>) [--force]"]
        GUI["🎨 portwatch (Unprivileged GTK4 + libadwaita)\nAdwApplicationWindow + PolicyKit Helper Bridge"]
    end

    ProcNet --> Parser
    ProcPid --> Mapper
    Parser --> Mapper
    Mapper --> Guard
    Guard --> Pidfd
    Guard --> CLI
    Guard --> GUI
    GUI -.->|"pkexec (System Sockets Only)"| CLI
```

---

## 📁 Repository Layout

```text
portwatch/
├── Cargo.toml                                        # Cargo workspace configuration
├── meson.build                                       # Top-level Meson build orchestrator
├── crates/
│   ├── core/                                         # Headless system & /proc logic (zero GTK)
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   └── lib.rs                                # TCP4/6 parser, /proc mapper, pidfd killer
│   │   └── tests/fixtures/                           # Captured /proc/net/tcp* unit test fixtures
│   └── cli/                                          # Terminal & Polkit helper binary (portwatch-cli)
│       ├── Cargo.toml
│       ├── meson.build                               # Meson build & install rule for portwatch-cli
│       └── src/
│           └── main.rs
├── src/                                              # GTK4 + libadwaita desktop application
│   ├── main.rs
│   ├── application.rs
│   ├── window.rs                                     # Socket list, filters, auto-refresh, inspector
│   ├── window.ui                                     # Composite template UI definition
│   ├── portwatch.gresource.xml                       # Embedded UI & icon resources
│   └── icons/scalable/apps/
│       └── me.yashgaurkar.PortWatch.svg              # Custom vector application icon
└── data/                                             # .desktop launcher, Polkit policy, metainfo, icons
```

---

## 🔒 Security & Design Principles

| Principle | How PortWatch Enforces It |
| :--- | :--- |
| **Unprivileged GUI** | The GTK4 / libadwaita interface never runs as root; only `portwatch-cli` is elevated via PolicyKit when needed. |
| **Never Guess Ownership** | Sockets owned by other users without elevated permissions are explicitly marked (`has_unowned_sockets`) with a clear banner prompt. |
| **Race-Free Verified Signaling** | Uses `pidfd_open` + `pidfd_send_signal` after verifying process `start_time` and socket inode ownership so signals never hit a recycled PID. |
| **System & Cross-User Guards** | Refuses to signal PID `<= 1`, kernel threads (`PF_KTHREAD`), PortWatch itself, or critical session/D-Bus daemons, and requires typed-port confirmation for cross-user targets. |
| **Confirmation & Unit Warnings** | Every `SIGTERM` and `SIGKILL` action requires confirmation displaying the full command line and `systemd` unit restart warning. |

---

## 🚀 Building & Installing

### 1. Install System Dependencies

**Arch Linux / CachyOS:**
```fish
sudo pacman -S --needed base-devel rust meson ninja pkgconf gtk4 libadwaita polkit desktop-file-utils appstream
```

**Fedora:**
```fish
sudo dnf install gcc rust cargo meson ninja-build pkg-config gtk4-devel libadwaita-devel polkit desktop-file-utils libappstream-glib
```

### 2. Build & System-Install Both Binaries (Meson)

Installing with `--prefix=/usr` places both `portwatch` and `portwatch-cli` in `/usr/bin` alongside the `.desktop` entry, icon, GSettings schema, and PolicyKit action (`/usr/share/polkit-1/actions/me.yashgaurkar.portwatch.policy`):

```fish
meson setup _build --prefix=/usr
meson compile -C _build
sudo meson install -C _build
```

Verify both installed commands:
```fish
which -a portwatch portwatch-cli
portwatch
```

*(In **GNOME Builder**, open the project with the **Host** build configuration and press **Ctrl+F5**.)*

### 3. CLI Usage & Core Tests

```fish
# List all listening TCP4/TCP6 sockets
portwatch-cli list

# Output structured JSON snapshot (useful for scripts & Polkit helper calls)
portwatch-cli list --json

# Filter listeners by port number
portwatch-cli --port 8080

# Safely terminate a listener by port or PID via pidfd (add --force for SIGKILL)
portwatch-cli kill --port 8080 [--force]
portwatch-cli kill <PID> [--force]

# Run headless core unit and integration tests (no display server required)
cargo test -p portwatch-core
```

---

## 🗺️ Roadmap

- [x] **v0.1.0 — Core & CLI:** `/proc/net/tcp*` parsers, inode-to-PID mapping, `systemd` unit detection, `pidfd` termination, and `portwatch-cli`.
- [x] **v0.2.0 — Native GTK4 Window:** `AdwApplicationWindow` socket list, live search bar, privilege warning banner, and `SIGTERM` confirmation dialog.
- [x] **v0.3.0 — Process Inspector & Branding:** Process tree detail dialog (`cwd`, `exe`, parent chain, inode), `SIGKILL` controls, and embedded custom SVG icon.
- [x] **v0.4.0 — Daily-Driver Controls:** Scope filter pills (`All Sockets`, `Exposed`, `Local Loopback`), 2-second auto-refresh toggle, and privilege elevation.
- [x] **v1.0.0 — Production Release:** Complete documentation, desktop launcher integration, and hardened workspace release.
- [x] **v1.1.0 & v1.1.1 — Polkit Isolation & Unified Meson Install:** PolicyKit CLI elevation (`me.yashgaurkar.portwatch.policy`), `portwatch-cli list --json` & `kill --port`, verified `pidfd` identity/safety guards, non-blocking UI scanner, and unified Meson install for both `portwatch` and `portwatch-cli`.
- [ ] **v1.2.0 — Future Enhancements:** UDP listener support (`/proc/net/udp*`), project Git-root grouping, and desktop port watch notifications (`GNotification`).

---

## ⚠️ Requirements & Limitations

- **Linux Kernel 5.3+:** Required for `pidfd_open` and `pidfd_send_signal`.
- **Network Namespaces:** `/proc/net/tcp*` reflects the host network namespace; processes inside unexposed container namespaces are not visible unless published to the host.
- **PolicyKit Elevation:** Unprivileged scans show full process details for your current UID; use the GUI's PolicyKit elevation prompt (or run `sudo portwatch-cli list`) to inspect system/root listeners.

---

## 📄 License

Licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [COPYING](COPYING) for details.
