use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp4,
    Tcp6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindScope {
    Loopback,
    AllInterfaces,
    SpecificInterface,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSocket {
    pub protocol: Protocol,
    pub local_addr: IpAddr,
    pub port: u16,
    pub uid: u32,
    pub inode: u64,
    pub bind_scope: BindScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub parent_chain: Vec<String>,
    pub systemd_unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    pub socket: ListenerSocket,
    pub process: Option<ProcessInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSnapshot {
    pub entries: Vec<PortEntry>,
    pub has_unowned_sockets: bool,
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

    let inode_to_pid = map_socket_inodes_to_pids();
    let mut process_cache: HashMap<u32, ProcessInfo> = HashMap::new();
    let mut has_unowned_sockets = false;
    let mut entries = Vec::with_capacity(sockets.len());

    for socket in sockets {
        let process = match inode_to_pid.get(&socket.inode).copied() {
            Some(pid) => {
                let info = process_cache
                    .entry(pid)
                    .or_insert_with(|| inspect_process(pid))
                    .clone();
                Some(info)
            }
            None => {
                has_unowned_sockets = true;
                None
            }
        };

        entries.push(PortEntry { socket, process });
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

fn map_socket_inodes_to_pids() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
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
            // Permission denied for other users' processes — expected without root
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
                            map.insert(inode, pid);
                        }
                    }
                }
            }
        }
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

    ProcessInfo {
        pid,
        comm,
        cmdline,
        exe,
        cwd,
        parent_chain,
        systemd_unit,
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
    // Fields after ')': 0=state, 1=ppid
    let ppid = after.split_whitespace().nth(1)?.parse::<u32>().ok()?;
    Some((comm, ppid))
}

fn parse_systemd_unit(cgroup_content: &str) -> Option<String> {
    for line in cgroup_content.lines() {
        let path = line.split(':').nth(2)?;
        for segment in path.split('/') {
            if segment.ends_with(".service") {
                return Some(segment.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationSignal {
    Term = 15, // SIGTERM (graceful)
    Kill = 9,  // SIGKILL (force)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalOutcome {
    Sent,
    AlreadyExited,
    PermissionDenied,
    Failed(i32),
}

/// Safely sends SIGTERM or SIGKILL using Linux `pidfd_open` + `pidfd_send_signal`
/// to prevent PID-reuse race conditions.
pub fn terminate_process_safely(pid: u32, signal: TerminationSignal) -> SignalOutcome {
    // x86_64 Linux syscall numbers: pidfd_open = 434, pidfd_send_signal = 424
    #[cfg(target_arch = "x86_64")]
    unsafe {
        const SYS_PIDFD_OPEN: isize = 434;
        const SYS_PIDFD_SEND_SIGNAL: isize = 424;

        let pidfd = syscall2(SYS_PIDFD_OPEN, pid as isize, 0);
        if pidfd < 0 {
            return map_errno(-pidfd as i32);
        }

        let res = syscall4(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd,
            signal as isize,
            0, // siginfo_t* = NULL
            0, // flags = 0
        );

        // Close pidfd (SYS_CLOSE = 3)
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
        SignalOutcome::Failed(38) // ENOSYS
    }
}

fn map_errno(errno: i32) -> SignalOutcome {
    match errno {
        3 => SignalOutcome::AlreadyExited,      // ESRCH
        1 | 13 => SignalOutcome::PermissionDenied, // EPERM / EACCES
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
    fn scans_live_loopback_listener_and_maps_current_pid() {
        // Bind an ephemeral TCP listener owned by this test process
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
        let proc = found.process.as_ref().expect("current process must be readable");
        assert_eq!(proc.pid, my_pid);
        assert!(proc.cwd.is_some());
    }
}
