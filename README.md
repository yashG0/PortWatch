# 🔌 PortWatch

![Rust](https://img.shields.io/badge/Rust-2021%2B-000000?logo=rust&logoColor=white)
![GTK4](https://img.shields.io/badge/GTK4-4.14%2B-4A86CF?logo=gtk&logoColor=white)
![libadwaita](https://img.shields.io/badge/libadwaita-1.5%2B-3584E4?logo=gnome&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Kernel%205.3%2B-FCC624?logo=linux&logoColor=black)
![Meson](https://img.shields.io/badge/Meson-Build-2C3E50?logo=meson&logoColor=white)
![Version](https://img.shields.io/badge/version-0.1.0--dev-blue)

**See what is holding your port, and free it safely.**

A local-first Linux port and process inspector built with **Rust**, **GTK4**, and **libadwaita**, paired with a script-friendly CLI sharing the same headless core.

---

## 💡 Why PortWatch?

Every backend developer eventually hits `Address already in use (os error 98)` and runs `ss -ltnp | grep 8000` or `lsof -i :5432` just to see what is holding a port and kill it.

PortWatch turns that terminal ritual into a **fast, glanceable, native GNOME utility**—showing which project directory or `systemd` unit owns every listening TCP port and letting you terminate your own processes without PID-reuse race conditions.

---

## ✨ Key Features

* 🔍 **Direct `/proc` Inspection:** Parses `/proc/net/tcp` and `/proc/net/tcp6` (`LISTEN` state) and correlates socket inodes to `/proc/<pid>/fd/*` with zero external daemons or `sudo` escalation.
* 📂 **Rich Developer Context:** Surfaces PID, full command line, executable path, current working directory (`cwd`), parent process chain, start time, and managing `systemd` unit (`/proc/<pid>/cgroup`).
* 🌐 **Bind-Scope Awareness:** Clearly distinguishes safe `Loopback` listeners (`127.0.0.1` / `::1`) from dev servers exposed on `All Interfaces` (`0.0.0.0` / `::`).
* 🛡️ **Zero-Race Safe Termination (`pidfd`):** Opens a Linux process file descriptor (`pidfd_open`) and re-verifies process start time and socket inode *after* opening before sending `SIGTERM` (`pidfd_send_signal`), eliminating recycled-PID mistakes.
* ⚙️ **Supervisor & Service Protection:** Detects processes managed by `systemd` units or container runtimes and displays clear hints (e.g., *Managed by `postgresql.service` — use `systemctl`*) instead of triggering restart loops.
* 💻 **Headless Core + CLI:** All `/proc` parsing, mapping, and signaling logic lives in `portwatch-core` with zero GTK dependencies, powering both the GUI and a CLI (`portwatch list`, `portwatch who <port>`).

---

## 🏗️ Architecture

PortWatch enforces a strict boundary between low-level Linux `/proc` inspection and the native GTK4 desktop shell:

```mermaid
flowchart TB
    subgraph Kernel["🐧 Linux Kernel (/proc)"]
        ProcNet["/proc/net/tcp & tcp6\n(Local addr, state 0A, uid, inode)"]
        ProcPid["/proc/<pid>/fd/* & metadata\n(cmdline, exe, cwd, stat, cgroup)"]
    end

    subgraph Core["🦀 portwatch-core (Headless Rust Library)"]
        Parser["Endian-Safe TCP4/TCP6 Parser"]
        Mapper["Inode → PID Resolver\n(Honest Inaccessible / Gone states)"]
        Guard["pidfd_open + Identity Re-verify\n& Safe SIGTERM / SIGKILL"]
    end

    subgraph Frontends["🖥️ Consumers"]
        CLI["⌨️ portwatch-cli (Clap)\nlist, who <port>, --json"]
        GUI["🎨 portwatch-app (GTK4 + libadwaita)\ngio::spawn_blocking + ListStore"]
    end

    ProcNet --> Parser
    ProcPid --> Mapper
    Parser --> Mapper
    Mapper --> Guard
    Guard --> CLI
    Guard --> GUI
```

---

## 📁 Repository Layout

```text
portwatch/
├── Cargo.toml                        # Cargo workspace configuration
├── meson.build                       # Top-level Meson build orchestrator
├── crates/
│   ├── core/                         # Headless system & /proc logic (zero GTK)
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── model.rs              # Listener, Owner, BindScope domain types
│   │   │   ├── procnet.rs            # /proc/net/tcp & tcp6 parsers
│   │   │   ├── procinfo.rs           # /proc/<pid>/{stat,cmdline,exe,cwd,status}
│   │   │   ├── mapping.rs            # Socket inode -> PID correlation
│   │   │   ├── cgroup.rs             # systemd unit detection
│   │   │   └── signal.rs             # pidfd_open verification & safe signaling
│   │   └── tests/fixtures/           # Captured /proc fixtures for unit tests
│   └── cli/                          # Script-friendly CLI (portwatch)
├── src/                              # GTK4 + libadwaita desktop application
│   ├── main.rs
│   ├── application.rs
│   ├── window.rs
│   └── window.ui
├── data/                             # .desktop, metainfo XML, icons, GResources
└── scripts/
    └── compare-with-ss.sh            # Ground-truth validation against `ss -ltnp`
```

---

## 🔒 Security & Design Principles

| Principle | How PortWatch Enforces It |
| :--- | :--- |
| **Never Guess Ownership** | Sockets owned by other users or processes that exit mid-scan are explicitly marked `Inaccessible` or `Gone`. |
| **Current User Only** | Never escalates privileges (`sudo`/`pkexec`), never signals PID 1, and never signals PortWatch itself. |
| **Verify Before Signaling** | `pidfd_open` is always followed by post-open verification of process `starttime` and socket inode before sending any signal. |
| **Non-Blocking UI** | All `/proc` directory scans run off the GTK main thread via `gio::spawn_blocking` and poll only while the window is visible. |
| **Native Distribution** | Built for native Linux installs (Meson, AUR `PKGBUILD`, RPM) rather than Flatpak sandboxes that hide host `/proc` namespaces. |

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

### 3. Run Core Tests & CLI (Cargo)
```fish
# Run headless core unit and integration tests (no display server required)
cargo test -p portwatch-core

# Run the CLI
cargo run -p portwatch-cli -- list
cargo run -p portwatch-cli -- who 8000
```

---

## 🗺️ Roadmap

* [ ] **v0.1.0 — Core & CLI:** `/proc/net/tcp*` parsers, inode-to-PID mapping, `systemd` unit detection, CLI (`list`, `who`), and `ss -ltnp` ground-truth verification.
* [ ] **v0.2.0 — Read-Only Native Window:** GTK4 + libadwaita split view, live diff-based refresh, search filtering, copy actions, and one-click `http://localhost:<port>` launch.
* [ ] **v0.3.0 — Safe Terminate:** `pidfd`-verified `SIGTERM` / `SIGKILL` flow, process tree option, and `AdwAlertDialog` confirmations.
* [ ] **v0.4.0 — Developer Workflows:** Grouping by project working directory (nearest Git root), custom port labels (`config.toml`), and user-triggered HTTP probes.
* [ ] **v0.5.0 — Watch Mode:** Desktop notifications (`GNotification`) when watched ports start or stop listening.

---

## ⚠️ Requirements & Limitations

* **Linux Kernel 5.3+:** Required for `pidfd_open` and `pidfd_send_signal`.
* **Network Namespaces:** `/proc/net/tcp*` reflects the host network namespace; processes inside unexposed container namespaces are not visible unless published to the host.
* **User Permissions:** Only processes owned by your current UID can be inspected in full or terminated.

---

## 📄 License

Licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [COPYING](COPYING) for details.