# 🔌 PortWatch

![Rust](https://img.shields.io/badge/Rust-2021%2B-000000?logo=rust&logoColor=white)
![GTK4](https://img.shields.io/badge/GTK4-4.14%2B-4A86CF?logo=gtk&logoColor=white)
![libadwaita](https://img.shields.io/badge/libadwaita-1.6%2B-3584E4?logo=gnome&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Kernel%205.3%2B-FCC624?logo=linux&logoColor=black)
![Meson](https://img.shields.io/badge/Meson-Build-2C3E50?logo=meson&logoColor=white)
![Version](https://img.shields.io/badge/version-1.0.0-brightgreen)

**See what is holding your port, and free it safely.**

A local-first Linux port and process inspector built with **Rust**, **GTK4**, and **libadwaita**, paired with a script-friendly CLI sharing the same headless core.

---

## 💡 Why PortWatch?

Every backend developer eventually hits `Address already in use (os error 98)` and runs `ss -ltnp | grep 8000` or `lsof -i :5432` just to see what is holding a port and kill it.

PortWatch turns that terminal ritual into a **fast, glanceable, native GNOME utility**—showing which project directory or `systemd` unit owns every listening TCP port and letting you terminate processes without PID-reuse race conditions.

---

## ✨ Key Features

- 🔍 **Direct `/proc` Inspection:** Parses `/proc/net/tcp` and `/proc/net/tcp6` (`TCP_LISTEN` state `0A`) and correlates socket inodes to `/proc/<pid>/fd/*` with zero external daemons.
- 📂 **Rich Developer Context:** Surfaces PID, full command line, executable path (`exe`), current working directory (`cwd`), parent process tree, kernel socket inode, and managing `systemd` unit (`/proc/<pid>/cgroup`).
- 🌐 **Bind-Scope Awareness & Filtering:** Clearly distinguishes safe `Local` loopback listeners (`127.0.0.0/8` / `::1`) from services exposed on `All Interfaces` (`0.0.0.0` / `::`) or specific LAN interfaces, with one-click filter pills (`All Sockets`, `Exposed`, `Local Loopback`) and live search.
- ⏱️ **Live Auto-Refresh & Privilege Elevation:** Optional 2-second auto-refresh toggle and an automatic `AdwBanner` with one-click **Relaunch as Root** (`pkexec`) when listeners belong to system services or other users.
- 🛡️ **Zero-Race Safe Termination (`pidfd`):** Opens a Linux process file descriptor (`pidfd_open`) and delivers `SIGTERM` or `SIGKILL` via `pidfd_send_signal`, eliminating recycled-PID race conditions.
- ⚙️ **Systemd Unit Protection:** Detects processes managed by `.service` units and warns inside the confirmation dialog when `systemd` may automatically restart the service.
- 💻 **Headless Core + CLI:** All `/proc` parsing, mapping, and `pidfd` signaling lives in `portwatch-core` with zero GTK dependencies, powering both the desktop UI and `portwatch-cli`.

---

## 🏗️ Architecture

PortWatch enforces a strict boundary between low-level Linux `/proc` inspection and the native GTK4 desktop shell:

```mermaid
flowchart TB
    subgraph Kernel["🐧 Linux Kernel (/proc & Syscalls)"]
        ProcNet["/proc/net/tcp & tcp6\n(Local addr, state 0A, uid, inode)"]
        ProcPid["/proc/<pid>/fd/* & metadata\n(comm, cmdline, exe, cwd, stat, cgroup)"]
        Pidfd["pidfd_open + pidfd_send_signal\n(Race-free SIGTERM / SIGKILL)"]
    end

    subgraph Core["🦀 portwatch-core (Headless Rust Library)"]
        Parser["Endian-Safe TCP4/TCP6 Parser"]
        Mapper["Inode → PID Resolver & Scope Classifier"]
        Guard["Safe pidfd Signal Dispatcher"]
    end

    subgraph Frontends["🖥️ Consumers"]
        CLI["⌨️ portwatch-cli\nlist, --port <PORT>, kill <PID> [--force]"]
        GUI["🎨 portwatch (GTK4 + libadwaita)\nAdwApplicationWindow + GResource"]
    end

    ProcNet --> Parser
    ProcPid --> Mapper
    Parser --> Mapper
    Mapper --> Guard
    Guard --> Pidfd
    Guard --> CLI
    Guard --> GUI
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
│   └── cli/                                          # Terminal companion binary (portwatch-cli)
│       ├── Cargo.toml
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
└── data/                                             # .desktop launcher, metainfo XML, icons
```

---

## 🔒 Security & Design Principles

| Principle | How PortWatch Enforces It |
| :--- | :--- |
| **Never Guess Ownership** | Sockets owned by other users without elevated permissions are explicitly marked as restricted with a clear banner prompt. |
| **Explicit Elevation Only** | Runs unprivileged by default; elevation happens only when the user explicitly clicks **Relaunch as Root** (`pkexec`). |
| **Race-Free Signaling** | Uses Linux `pidfd_open` + `pidfd_send_signal` so signals target the exact process instance rather than a recycled PID. |
| **Confirmation & Unit Warnings** | Every `SIGTERM` and `SIGKILL` action requires confirmation in an `AdwAlertDialog` displaying the full command line and `systemd` unit warning. |
| **Native Distribution** | Built for native Linux installs (Meson / GNOME Builder) with full access to host `/proc` namespaces. |

---

## 🚀 Building & Running

### 1. Install System Dependencies

**Arch Linux / CachyOS:**
```fish
sudo pacman -S --needed base-devel rust meson ninja pkgconf gtk4 libadwaita desktop-file-utils appstream
```

**Fedora:**
```fish
sudo dnf install gcc rust cargo meson ninja-build pkg-config gtk4-devel libadwaita-devel desktop-file-utils libappstream-glib
```

### 2. Build & Launch the Desktop App (Meson)
```fish
meson setup _build
meson compile -C _build
_build/src/portwatch
```

*(In **GNOME Builder**, open the project with the **Host** build configuration and press **Ctrl+F5**.)*

### 3. Run Core Tests & CLI (Cargo)
```fish
# Run headless core unit and integration tests (no display server required)
cargo test -p portwatch-core

# List all listening TCP4/TCP6 sockets
cargo run -p portwatch-cli

# Filter listeners by port number
cargo run -p portwatch-cli -- --port 8080

# Safely terminate a process via pidfd (add --force for SIGKILL)
cargo run -p portwatch-cli -- kill <PID> [--force]
```

---

## 🗺️ Roadmap

- [x] **v0.1.0 — Core & CLI:** `/proc/net/tcp*` parsers, inode-to-PID mapping, `systemd` unit detection, `pidfd` termination, and `portwatch-cli`.
- [x] **v0.2.0 — Native GTK4 Window:** `AdwApplicationWindow` socket list, live search bar, privilege warning banner, and `SIGTERM` confirmation dialog.
- [x] **v0.3.0 — Process Inspector & Branding:** Process tree detail dialog (`cwd`, `exe`, parent chain, inode), `SIGKILL` controls, and embedded custom SVG icon.
- [x] **v0.4.0 — Daily-Driver Controls:** Scope filter pills (`All Sockets`, `Exposed`, `Local Loopback`), 2-second auto-refresh toggle, and `pkexec` elevation.
- [x] **v1.0.0 — Production Release:** Complete documentation, desktop launcher integration, and hardened workspace release.
- [ ] **v1.1.0 — Future Enhancements:** UDP listener support (`/proc/net/udp*`), project Git-root grouping, and desktop port watch notifications (`GNotification`).

---

## ⚠️ Requirements & Limitations

- **Linux Kernel 5.3+:** Required for `pidfd_open` and `pidfd_send_signal`.
- **Network Namespaces:** `/proc/net/tcp*` reflects the host network namespace; processes inside unexposed container namespaces are not visible unless published to the host.
- **User Permissions:** Unprivileged scans show full process details for your current UID; click **Relaunch as Root** (or run `sudo portwatch-cli`) to inspect system/root listeners.

---

## 📄 License

Licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [COPYING](COPYING) for details.
