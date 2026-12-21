use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use serde::{Deserialize, Serialize};

const PF_KTHREAD: u64 = 0x0020_0000;
const CRITICAL_UNITS: &[&str] = &[
    "dbus.service",
    "dbus-broker.service",
    "systemd-logind.service",
    "gdm.service",
    "sddm.service",
    "lightdm.service",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp4,
    Tcp6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindScope {
    Loopback,
    AllInterfaces,
    SpecificInterface,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerSocket {
    pub protocol: Protocol,
    pub local_addr: IpAddr,
    pub port: u16,
    pub uid: u32,
    pub inode: u64,
    pub bind_scope: BindScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub parent_chain: Vec<String>,
    pub systemd_unit: Option<String>,
    pub start_time: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEntry {
    pub socket: ListenerSocket,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub entries: Vec<PortEntry>,
    pub has_unowned_sockets: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTarget {
    pub pid: u32,
    pub start_time: u64,
    pub inode: u64,
    pub systemd_unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitConfirmation {
    Exited,
    StillRunning,
    AlreadyGone,
    PermissionDenied,
    IdentityMismatch(&'static str),
    Blocked(&'static str),
    Failed(i32),
}

impl ListenerSocket {
    pub fn classify_scope(addr: IpAddr) -> BindScope {
        match addr {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    BindScope::Loopback
                } else if v4.is_unspecified() {
                    BindScope::AllInterfaces
                } else {
                    BindScope::SpecificInterface
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    BindScope::Loopback
                } else if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    Self::classify_scope(IpAddr::V4(mapped_v4))
                } else if v6.is_unspecified() {
                    BindScope::AllInterfaces
                } else {
                    BindScope::SpecificInterface
                }
            }
        }
    }
}

/// Scans `/proc/net/tcp` and `/proc/net/tcp6` and maps listening sockets to local processes.
pub fn scan_listening_ports() -> std::io::Result<ScanSnapshot> {
    let mut sockets = Vec::new();

    if let Ok(tcp4) = fs::read_to_string("/proc/net/tcp") {
        sockets.extend(parse_proc_net_tcp(&tcp4, Protocol::Tcp4));
    }
    if let Ok(tcp6) = fs::read_to_string("/proc/net/tcp6") {
        sockets.extend(parse_proc_net_tcp(&tcp6, Protocol::Tcp6));
    }

    let inode_to_pids = map_socket_inodes_to_pids();
    let mut process_cache: HashMap<u32, ProcessInfo> = HashMap::new();
    let mut has_unowned_sockets = false;
    let mut entries = Vec::with_capacity(sockets.len());

    for socket in sockets {
        let processes = match inode_to_pids.get(&socket.inode) {
            Some(pids) if !pids.is_empty() => pids
                .iter()
                .map(|&pid| {
                    process_cache
                        .entry(pid)
                        .or_insert_with(|| inspect_process(pid))
                        .clone()
                })
                .collect(),
            _ => {
                has_unowned_sockets = true;
                Vec::new()
            }
        };

        entries.push(PortEntry { socket, processes });
    }

    entries.sort_by_key(|e| e.socket.port);

    Ok(ScanSnapshot {
        entries,
        has_unowned_sockets,
    })
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6` contents and returns all `LISTEN` (`0A`) sockets.
pub fn parse_proc_net_tcp(content: &str, protocol: Protocol) -> Vec<ListenerSocket> {
    let mut listeners = Vec::new();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || cols[3] != "0A" {
            continue;
        }

        let Some((local_addr, port)) = parse_hex_endpoint(cols[1], protocol) else {
            continue;
        };
        let Ok(uid) = cols[7].parse::<u32>() else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };

        listeners.push(ListenerSocket {
            protocol,
            local_addr,
            port,
            uid,
            inode,
            bind_scope: ListenerSocket::classify_scope(local_addr),
        });
    }

    listeners
}

fn parse_hex_endpoint(endpoint: &str, protocol: Protocol) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = endpoint.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let ip = match protocol {
        Protocol::Tcp4 => {
            if addr_hex.len() != 8 {
                return None;
            }
            let raw = u32::from_str_radix(addr_hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
        }
        Protocol::Tcp6 => {
            if addr_hex.len() != 32 {
                return None;
            }
            let mut bytes = [0u8; 16];
            for (i, chunk) in addr_hex.as_bytes().chunks(8).enumerate() {
                let word_str = std::str::from_utf8(chunk).ok()?;
                let word = u32::from_str_radix(word_str, 16).ok()?;
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
    };

    Some((ip, port))
}

fn map_socket_inodes_to_pids() -> HashMap<u64, Vec<u32>> {
    map_socket_inodes_to_pids_in(Path::new("/proc"))
}

fn map_socket_inodes_to_pids_in(proc_root: &Path) -> HashMap<u64, Vec<u32>> {
    let mut map: HashMap<u64, Vec<u32>> = HashMap::new();
    let Ok(proc_entries) = fs::read_dir(proc_root) else {
        return map;
    };

    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };

        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(target_str) = target.to_str() {
                    if let Some(inode_str) = target_str
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                    {
                        if let Ok(inode) = inode_str.parse::<u64>() {
                            let pids = map.entry(inode).or_default();
                            if !pids.contains(&pid) {
                                pids.push(pid);
                            }
                        }
                    }
                }
            }
        }
    }

    for pids in map.values_mut() {
        pids.sort_unstable();
    }

    map
}

fn inspect_process(pid: u32) -> ProcessInfo {
    let proc_path = PathBuf::from(format!("/proc/{pid}"));

    let comm = fs::read_to_string(proc_path.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("pid-{pid}"));

    let cmdline = fs::read(proc_path.join("cmdline"))
        .ok()
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| comm.clone());

    let exe = fs::read_link(proc_path.join("exe")).ok();
    let cwd = fs::read_link(proc_path.join("cwd")).ok();
    let parent_chain = build_parent_chain(pid);
    let systemd_unit = fs::read_to_string(proc_path.join("cgroup"))
        .ok()
        .and_then(|cg| parse_systemd_unit(&cg));
    let start_time = read_stat_fields(pid).map(|(_, _, st)| st);

    ProcessInfo {
        pid,
        comm,
        cmdline,
        exe,
        cwd,
        parent_chain,
        systemd_unit,
        start_time,
    }
}

fn build_parent_chain(start_pid: u32) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = start_pid;

    for _ in 0..8 {
        let Some((comm, ppid)) = read_stat_comm_and_ppid(current) else {
            break;
        };
        chain.push(comm);
        if ppid <= 1 || ppid == current {
            break;
        }
        current = ppid;
    }

    chain.reverse();
    chain
}

fn read_stat_comm_and_ppid(pid: u32) -> Option<(String, u32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open_paren = stat.find('(')?;
    let close_paren = stat.rfind(')')?;
    let comm = stat[open_paren + 1..close_paren].to_string();
    let after = stat.get(close_paren + 2..)?;
    let ppid = after.split_whitespace().nth(1)?.parse::<u32>().ok()?;
    Some((comm, ppid))
}

/// Returns `(ppid, flags, start_time)` from `/proc/<pid>/stat` (fields 4, 9, and 22).
pub fn read_stat_fields(pid: u32) -> Option<(u32, u64, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close_paren = stat.rfind(')')?;
    let after = stat.get(close_paren + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let flags = fields.get(6)?.parse::<u64>().ok()?;
    let start_time = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, flags, start_time))
}

pub fn process_holds_inode(pid: u32, inode: u64) -> bool {
    let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    let needle = format!("socket:[{inode}]");
    fds.flatten().any(|fd| {
        fs::read_link(fd.path())
            .ok()
            .and_then(|p| p.to_str().map(|s| s == needle))
            .unwrap_or(false)
    })
}

pub fn check_target_guards(target: &VerifiedTarget) -> Result<(), &'static str> {
    let cgroup_content = fs::read_to_string(format!("/proc/{}/cgroup", target.pid)).ok();
    check_target_guards_with_cgroup(target, cgroup_content.as_deref())
}

fn check_target_guards_with_cgroup(
    target: &VerifiedTarget,
    cgroup_content: Option<&str>,
) -> Result<(), &'static str> {
    if target.pid <= 1 {
        return Err("refusing to signal PID <= 1");
    }
    if target.pid == std::process::id() {
        return Err("refusing to signal PortWatch itself");
    }
    if let Some(unit) = cgroup_content.and_then(parse_systemd_unit) {
        if CRITICAL_UNITS.iter().any(|u| u.eq_ignore_ascii_case(&unit)) {
            return Err("refusing to signal protected system unit");
        }
    }
    if let Some((_, flags, _)) = read_stat_fields(target.pid) {
        if (flags & PF_KTHREAD) != 0 {
            return Err("refusing to signal kernel thread");
        }
    }
    Ok(())
}

pub fn parse_systemd_unit(cgroup_content: &str) -> Option<String> {
    let mut deepest: Option<(usize, &str)> = None;
    for line in cgroup_content.lines() {
        let Some(path) = line.split(':').nth(2) else {
            continue;
        };
        for (depth, segment) in path.split('/').enumerate() {
            if segment.ends_with(".service") && !segment.starts_with("user@") {
                match deepest {
                    Some((best_depth, _)) if depth < best_depth => {}
                    _ => deepest = Some((depth, segment)),
                }
            }
        }
    }
    deepest.map(|(_, seg)| seg.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationSignal {
    Term = 15,
    Kill = 9,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalOutcome {
    Sent,
    AlreadyExited,
    PermissionDenied,
    Failed(i32),
}

/// Sends `signal` via `pidfd_open` + `pidfd_send_signal` after checking guards and
/// re-verifying `start_time` and socket `inode` post-`pidfd_open`, then polls `pidfd`
/// until exit or `timeout`.
pub fn terminate_and_confirm_exit(
    target: &VerifiedTarget,
    signal: TerminationSignal,
    timeout: Duration,
) -> ExitConfirmation {
    if let Err(reason) = check_target_guards(target) {
        return ExitConfirmation::Blocked(reason);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe {
        const SYS_PIDFD_OPEN: isize = 434;
        const SYS_PIDFD_SEND_SIGNAL: isize = 424;
        const SYS_POLL: isize = 7;
        const POLLIN: i16 = 0x0001;
        const POLLHUP: i16 = 0x0010;

        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }

        let raw_fd = syscall2(SYS_PIDFD_OPEN, target.pid as isize, 0);
        if raw_fd < 0 {
            return match -raw_fd as i32 {
                3 => ExitConfirmation::AlreadyGone,
                1 | 13 => ExitConfirmation::PermissionDenied,
                code => ExitConfirmation::Failed(code),
            };
        }
        let pidfd = OwnedFd::from_raw_fd(raw_fd as i32);

        let Some((_, _, live_start)) = read_stat_fields(target.pid) else {
            return ExitConfirmation::IdentityMismatch(
                "failed to re-read /proc/<pid>/stat after pidfd_open",
            );
        };
        if live_start != target.start_time {
            return ExitConfirmation::IdentityMismatch(
                "process start_time changed after pidfd_open",
            );
        }
        if !process_holds_inode(target.pid, target.inode) {
            return ExitConfirmation::IdentityMismatch("socket inode no longer held by target PID");
        }

        let rc = syscall4(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd.as_raw_fd() as isize,
            signal as isize,
            0,
            0,
        );
        if rc < 0 {
            return match -rc as i32 {
                3 => ExitConfirmation::AlreadyGone,
                1 | 13 => ExitConfirmation::PermissionDenied,
                code => ExitConfirmation::Failed(code),
            };
        }

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return ExitConfirmation::StillRunning;
            }
            let step_ms = remaining.as_millis().min(200) as isize;
            let mut pfd = PollFd {
                fd: pidfd.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            let polled = syscall3(SYS_POLL, &mut pfd as *mut PollFd as isize, 1, step_ms);
            if polled > 0 && (pfd.revents & (POLLIN | POLLHUP)) != 0 {
                return ExitConfirmation::Exited;
            }
            if !PathBuf::from(format!("/proc/{}", target.pid)).exists() {
                return ExitConfirmation::Exited;
            }
        }
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (target, signal, timeout);
        ExitConfirmation::Failed(38)
    }
}

pub fn terminate_process_safely(pid: u32, signal: TerminationSignal) -> SignalOutcome {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        const SYS_PIDFD_OPEN: isize = 434;
        const SYS_PIDFD_SEND_SIGNAL: isize = 424;

        let pidfd = syscall2(SYS_PIDFD_OPEN, pid as isize, 0);
        if pidfd < 0 {
            return map_errno(-pidfd as i32);
        }

        let res = syscall4(SYS_PIDFD_SEND_SIGNAL, pidfd, signal as isize, 0, 0);
        let _ = syscall1(3, pidfd);

        if res < 0 {
            map_errno(-res as i32)
        } else {
            SignalOutcome::Sent
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (pid, signal);
        SignalOutcome::Failed(38)
    }
}

fn map_errno(errno: i32) -> SignalOutcome {
    match errno {
        3 => SignalOutcome::AlreadyExited,
        1 | 13 => SignalOutcome::PermissionDenied,
        other => SignalOutcome::Failed(other),
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall1(num: isize, a1: isize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a1,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall2(num: isize, a1: isize, a2: isize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a1,
        in("rsi") a2,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall3(num: isize, a1: isize, a2: isize, a3: isize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn syscall4(num: isize, a1: isize, a2: isize, a3: isize, a4: isize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::process::Command;

    #[test]
    fn parses_cachyos_fixtures_accurately() {
        let tcp4_raw = include_str!("../tests/fixtures/proc_net_tcp.txt");
        let tcp6_raw = include_str!("../tests/fixtures/proc_net_tcp6.txt");

        let v4 = parse_proc_net_tcp(tcp4_raw, Protocol::Tcp4);
        let v6 = parse_proc_net_tcp(tcp6_raw, Protocol::Tcp6);

        assert!(v4.iter().any(|s| s.port == 5355
            && s.local_addr == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            && s.bind_scope == BindScope::AllInterfaces));

        assert!(v6.iter().any(|s| s.port == 5355
            && s.local_addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            && s.bind_scope == BindScope::AllInterfaces));
    }

    #[test]
    fn ignores_malformed_rows_and_classifies_ipv4_mapped_v6() {
        let tcp6_mixed = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0000000000000000 100 0 0 10 0
   1: BADHEX:0050 0000:0000 0A 00 00 00 0 1000 0 12345
   2: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 06 00000000:00000000 00:00000000 00000000  1000        0 55555
";
        let parsed = parse_proc_net_tcp(tcp6_mixed, Protocol::Tcp6);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].port, 8080);
        assert_eq!(parsed[0].bind_scope, BindScope::Loopback);
    }

    #[test]
    fn scans_live_loopback_listener_and_maps_current_pid() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();

        let snapshot = scan_listening_ports().expect("scan /proc");
        let found = snapshot
            .entries
            .iter()
            .find(|e| e.socket.port == port)
            .expect("ephemeral listener must appear in snapshot");

        assert_eq!(found.socket.bind_scope, BindScope::Loopback);
        let proc = found
            .processes
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current process must be readable");
        assert_eq!(proc.pid, my_pid);
        assert!(proc.cwd.is_some());
        assert!(proc.start_time.is_some());
    }

    #[test]
    fn child_listener_identity_mismatch_leaves_child_alive_and_valid_target_exits() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind port 0");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let mut child = Command::new("python3")
            .args([
                "-c",
                &format!(
                    "import socket, time; s = socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1); time.sleep(30)"
                ),
            ])
            .spawn()
            .expect("spawn child listener");

        let child_pid = child.id();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut found_entry = None;
            for _ in 0..40 {
                if let Ok(snap) = scan_listening_ports() {
                    if let Some(e) = snap.entries.into_iter().find(|e| {
                        e.socket.port == port && e.processes.iter().any(|p| p.pid == child_pid)
                    }) {
                        found_entry = Some(e);
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            let entry = found_entry.expect("child socket should be visible in scan");
            let proc = entry
                .processes
                .into_iter()
                .find(|p| p.pid == child_pid)
                .expect("child process should be owned by current user");
            assert_eq!(proc.pid, child_pid);
            let real_start = proc.start_time.expect("child start_time present");

            let tampered = VerifiedTarget {
                pid: child_pid,
                start_time: real_start.wrapping_add(999),
                inode: entry.socket.inode,
                systemd_unit: proc.systemd_unit.clone(),
            };

            let err = terminate_and_confirm_exit(
                &tampered,
                TerminationSignal::Term,
                Duration::from_millis(200),
            );
            assert!(matches!(err, ExitConfirmation::IdentityMismatch(_)));
            assert!(
                child.try_wait().unwrap().is_none(),
                "child must remain alive after mismatch"
            );

            let genuine = VerifiedTarget {
                pid: child_pid,
                start_time: real_start,
                inode: entry.socket.inode,
                systemd_unit: proc.systemd_unit,
            };
            let status = terminate_and_confirm_exit(
                &genuine,
                TerminationSignal::Term,
                Duration::from_secs(2),
            );
            assert_eq!(status, ExitConfirmation::Exited);
        }));

        let _ = child.kill();
        let _ = child.wait();

        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    #[test]
    fn parse_systemd_unit_returns_deepest_non_user_service() {
        assert_eq!(
            parse_systemd_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/myapp.service\n"
            ),
            Some("myapp.service".to_string())
        );
        assert_eq!(
            parse_systemd_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/session.slice/dbus-broker.service\n"
            ),
            Some("dbus-broker.service".to_string())
        );
        assert_eq!(
            parse_systemd_unit("0::/user.slice/user-1000.slice/user@1000.service\n"),
            None
        );
        assert_eq!(
            parse_systemd_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo.scope\n"
            ),
            None
        );
        assert_eq!(
            parse_systemd_unit("0::/system.slice/parent.service/child.service\n"),
            Some("child.service".to_string())
        );
        assert_eq!(
            parse_systemd_unit("0::/system.slice/sshd.service\n"),
            Some("sshd.service".to_string())
        );
        let cgroup_v1 = "\nmalformed-line\n12:memory:/system.slice\n1:name=systemd:/user.slice/user-1000.slice/user@1000.service/app.slice/worker.service\n";
        assert_eq!(
            parse_systemd_unit(cgroup_v1),
            Some("worker.service".to_string())
        );
    }

    #[test]
    fn guard_derives_unit_from_cgroup_even_when_target_unit_is_none_or_spoofed() {
        let base = VerifiedTarget {
            pid: 999_999,
            start_time: 123,
            inode: 456,
            systemd_unit: None,
        };
        let dbus_cg =
            "0::/user.slice/user-1000.slice/user@1000.service/session.slice/dbus-broker.service\n";
        assert_eq!(
            check_target_guards_with_cgroup(&base, Some(dbus_cg)),
            Err("refusing to signal protected system unit")
        );

        let spoofed = VerifiedTarget {
            systemd_unit: Some("harmless.service".to_string()),
            ..base.clone()
        };
        let logind_cg = "0::/system.slice/systemd-logind.service\n";
        assert_eq!(
            check_target_guards_with_cgroup(&spoofed, Some(logind_cg)),
            Err("refusing to signal protected system unit")
        );

        let user_app_cg =
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/myapp.service\n";
        assert_eq!(
            check_target_guards_with_cgroup(&base, Some(user_app_cg)),
            Ok(())
        );

        let user_manager_only = "0::/user.slice/user-1000.slice/user@1000.service\n";
        assert_eq!(
            check_target_guards_with_cgroup(&base, Some(user_manager_only)),
            Ok(())
        );
    }

    #[cfg(unix)]
    #[test]
    fn maps_every_pid_holding_same_socket_inode_in_fake_proc() {
        use std::os::unix::fs::symlink;

        let temp = std::env::temp_dir().join(format!(
            "portwatch-inode-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = fs::remove_dir_all(&temp);
        let fd_a = temp.join("200").join("fd");
        let fd_b = temp.join("100").join("fd");
        fs::create_dir_all(&fd_a).unwrap();
        fs::create_dir_all(&fd_b).unwrap();

        symlink("socket:[98765]", fd_a.join("3")).unwrap();
        symlink("socket:[98765]", fd_a.join("4")).unwrap();
        symlink("socket:[98765]", fd_b.join("5")).unwrap();
        symlink("socket:[11111]", fd_b.join("6")).unwrap();

        let map = map_socket_inodes_to_pids_in(&temp);
        let _ = fs::remove_dir_all(&temp);

        assert_eq!(map.get(&98765), Some(&vec![100, 200]));
        assert_eq!(map.get(&11111), Some(&vec![100]));
    }

    #[cfg(unix)]
    #[test]
    fn scans_shared_socket_inode_held_by_parent_and_forked_child() {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let script = r#"
import os, signal, socket, time
s = socket.socket()
s.bind(('127.0.0.1', PORT))
s.listen(1)
child = os.fork()
if child == 0:
    time.sleep(30)
else:
    print(child, flush=True)
    try:
        time.sleep(30)
    finally:
        try:
            os.kill(child, signal.SIGKILL)
        except OSError:
            pass
"#
        .replace("PORT", &port.to_string());

        let mut parent = Command::new("python3")
            .args(["-u", "-c", &script])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn python parent");
        let parent_pid = parent.id();
        let stdout = parent.stdout.take().expect("piped stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read child pid");
        let child_pid: u32 = line.trim().parse().expect("valid child pid");

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut found = None;
            for _ in 0..40 {
                if let Ok(snap) = scan_listening_ports() {
                    if let Some(e) = snap.entries.into_iter().find(|e| e.socket.port == port) {
                        let pids: Vec<u32> = e.processes.iter().map(|p| p.pid).collect();
                        if pids.contains(&parent_pid) && pids.contains(&child_pid) {
                            found = Some(pids);
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let pids = found.expect("both parent and forked child PIDs must be reported");
            assert!(pids.contains(&parent_pid));
            assert!(pids.contains(&child_pid));
        }));

        let _ = parent.kill();
        let _ = parent.wait();
        let _ = terminate_process_safely(child_pid, TerminationSignal::Kill);

        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }
}
