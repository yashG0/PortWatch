use portwatch_core::{
    parse_systemd_unit, read_stat_fields, scan_listening_ports, terminate_and_confirm_exit,
    BindScope, ExitConfirmation, Protocol, ScanSnapshot, TerminationSignal, VerifiedTarget,
};
use std::env;
use std::process;
use std::time::Duration;

const EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        Some("kill") => handle_kill(&args[1..]),
        Some("--json") => list_ports(None, true),
        Some("--port") | Some("-p") => {
            let port: u16 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| {
                    eprintln!("Usage: portwatch-cli --port <PORT>");
                    process::exit(2);
                });
            let json = args.iter().any(|a| a == "--json");
            list_ports(Some(port), json);
        }
        None | Some("list") => {
            let json = args.iter().any(|a| a == "--json");
            list_ports(None, json);
        }
        Some("--help") | Some("-h") => print_help(),
        Some(other) => {
            eprintln!("Unknown command: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn list_ports(filter_port: Option<u16>, json: bool) {
    let mut snapshot = match scan_listening_ports() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to scan /proc: {e}");
            process::exit(1);
        }
    };

    if let Some(target) = filter_port {
        snapshot.entries.retain(|e| e.socket.port == target);
    }

    if json {
        match serde_json::to_string(&snapshot) {
            Ok(out) => {
                println!("{out}");
                return;
            }
            Err(e) => {
                eprintln!("Failed to serialize JSON snapshot: {e}");
                process::exit(1);
            }
        }
    }

    println!(
        "{:<6} {:<7} {:<24} {:<10} {:<8} {:<18} {}",
        "PROTO", "PORT", "ADDRESS", "SCOPE", "PID", "PROCESS", "UNIT / CMD"
    );
    println!("{}", "-".repeat(92));

    for entry in snapshot.entries {
        let proto = match entry.socket.protocol {
            Protocol::Tcp4 => "TCP4",
            Protocol::Tcp6 => "TCP6",
        };
        let scope = match entry.socket.bind_scope {
            BindScope::Loopback => "Local",
            BindScope::AllInterfaces => "Exposed",
            BindScope::SpecificInterface => "LAN",
        };

        if entry.processes.is_empty() {
            println!(
                "{:<6} {:<7} {:<24} {:<10} {:<8} {:<18} (uid {})",
                proto,
                entry.socket.port,
                entry.socket.local_addr,
                scope,
                "-",
                "<restricted>",
                entry.socket.uid
            );
        } else {
            for p in &entry.processes {
                let detail = p.systemd_unit.as_deref().unwrap_or(p.cmdline.as_str());
                println!(
                    "{:<6} {:<7} {:<24} {:<10} {:<8} {:<18} {}",
                    proto,
                    entry.socket.port,
                    entry.socket.local_addr,
                    scope,
                    p.pid,
                    p.comm,
                    truncate(detail, 42)
                );
            }
        }
    }

    if snapshot.has_unowned_sockets {
        println!("\nNote: Some listeners belong to other users (inspect restricted PIDs with elevated privileges).");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KillRequest {
    ByPort {
        port: u16,
        signal: TerminationSignal,
    },
    ByPid {
        pid: u32,
        start_time: Option<u64>,
        inode: Option<u64>,
        signal: TerminationSignal,
    },
}

fn parse_kill_args(args: &[String]) -> Result<KillRequest, String> {
    let mut signal = TerminationSignal::Term;
    let mut port_arg: Option<u16> = None;
    let mut pid_arg: Option<u32> = None;
    let mut start_time_arg: Option<u64> = None;
    let mut inode_arg: Option<u64> = None;
    let mut iter = args.iter().peekable();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--force" | "-9" => signal = TerminationSignal::Kill,
            "--port" | "-p" => {
                let Some(val) = iter.next().and_then(|s| s.parse::<u16>().ok()) else {
                    return Err(
                        "Error: --port requires a valid TCP port number (1-65535).".to_string(),
                    );
                };
                port_arg = Some(val);
            }
            "--start-time" => {
                let Some(val) = iter.next().and_then(|s| s.parse::<u64>().ok()) else {
                    return Err("Error: --start-time requires a valid integer.".to_string());
                };
                start_time_arg = Some(val);
            }
            "--inode" => {
                let Some(val) = iter.next().and_then(|s| s.parse::<u64>().ok()) else {
                    return Err("Error: --inode requires a valid integer.".to_string());
                };
                inode_arg = Some(val);
            }
            other => {
                if let Some(val_str) = other.strip_prefix("--port=") {
                    let Ok(val) = val_str.parse::<u16>() else {
                        return Err(format!("Error: invalid port in '{other}'."));
                    };
                    port_arg = Some(val);
                } else if let Some(val_str) = other.strip_prefix("--start-time=") {
                    let Ok(val) = val_str.parse::<u64>() else {
                        return Err(format!("Error: invalid start-time in '{other}'."));
                    };
                    start_time_arg = Some(val);
                } else if let Some(val_str) = other.strip_prefix("--inode=") {
                    let Ok(val) = val_str.parse::<u64>() else {
                        return Err(format!("Error: invalid inode in '{other}'."));
                    };
                    inode_arg = Some(val);
                } else if pid_arg.is_none() {
                    let Ok(pid) = other.parse::<u32>() else {
                        return Err(
                            "Usage: portwatch-cli kill (<PID> [--start-time <TICKS> --inode <INODE>] | --port <PORT>) [--force]".to_string(),
                        );
                    };
                    pid_arg = Some(pid);
                } else {
                    return Err(format!("Unexpected argument: {other}"));
                }
            }
        }
    }

    match (port_arg, pid_arg) {
        (Some(_), Some(_)) => {
            Err("Error: specify either <PID> or --port <PORT>, not both.".to_string())
        }
        (None, None) => Err(
            "Usage: portwatch-cli kill (<PID> [--start-time <TICKS> --inode <INODE>] | --port <PORT>) [--force]".to_string(),
        ),
        (Some(_), None) if start_time_arg.is_some() || inode_arg.is_some() => {
            Err("Error: --start-time and --inode can only be used with <PID>.".to_string())
        }
        (Some(port), None) => Ok(KillRequest::ByPort { port, signal }),
        (None, Some(pid)) => {
            if start_time_arg.is_some() != inode_arg.is_some() {
                return Err(
                    "Error: --start-time and --inode must be supplied together.".to_string(),
                );
            }
            Ok(KillRequest::ByPid {
                pid,
                start_time: start_time_arg,
                inode: inode_arg,
                signal,
            })
        }
    }
}

fn handle_kill(args: &[String]) {
    let request = parse_kill_args(args).unwrap_or_else(|msg| {
        eprintln!("{msg}");
        process::exit(2);
    });

    let (target, sig) = match request {
        KillRequest::ByPort { port, signal } => (resolve_target_by_port(port), signal),
        KillRequest::ByPid {
            pid,
            start_time: Some(start_time),
            inode: Some(inode),
            signal,
        } => (
            VerifiedTarget {
                pid,
                start_time,
                inode,
                systemd_unit: None,
            },
            signal,
        ),
        KillRequest::ByPid {
            pid,
            start_time: _,
            inode: _,
            signal,
        } => (resolve_target_by_pid(pid), signal),
    };

    let status = terminate_and_confirm_exit(&target, sig, EXIT_WAIT_TIMEOUT);
    match status {
        ExitConfirmation::Exited => {
            println!("Confirmed exited: PID {} (via pidfd).", target.pid);
        }
        ExitConfirmation::StillRunning => {
            eprintln!(
                "PID {} is still running after {:?}; re-run with --force (SIGKILL) if needed.",
                target.pid, EXIT_WAIT_TIMEOUT
            );
            process::exit(1);
        }
        ExitConfirmation::AlreadyGone => {
            eprintln!("PID {} already exited before signal could be delivered.", target.pid);
            process::exit(1);
        }
        ExitConfirmation::PermissionDenied => {
            eprintln!("Permission denied sending {:?} to PID {}.", sig, target.pid);
            process::exit(1);
        }
        ExitConfirmation::IdentityMismatch(reason) => {
            eprintln!(
                "Aborted signaling PID {}: identity mismatch ({reason}).",
                target.pid
            );
            process::exit(1);
        }
        ExitConfirmation::Blocked(reason) => {
            eprintln!("Blocked signaling PID {}: {reason}.", target.pid);
            process::exit(1);
        }
        ExitConfirmation::Failed(errno) => {
            eprintln!("Failed to signal PID {} (errno {errno}).", target.pid);
            process::exit(1);
        }
    }
}

fn resolve_target_by_port(port: u16) -> VerifiedTarget {
    let snapshot = match scan_listening_ports() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to scan /proc: {e}");
            process::exit(1);
        }
    };

    resolve_port_from_snapshot(&snapshot, port).unwrap_or_else(|msg| {
        eprintln!("{msg}");
        process::exit(1);
    })
}

fn resolve_port_from_snapshot(snapshot: &ScanSnapshot, port: u16) -> Result<VerifiedTarget, String> {
    let matching: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|e| e.socket.port == port)
        .collect();

    if matching.is_empty() {
        return Err(format!("No listening socket found on port :{port}."));
    }

    let mut owned_by_pid: Vec<(&portwatch_core::ListenerSocket, &portwatch_core::ProcessInfo)> =
        Vec::new();
    let mut unowned_inodes: Vec<u64> = Vec::new();

    for entry in matching {
        if entry.processes.is_empty() {
            unowned_inodes.push(entry.socket.inode);
        } else {
            for proc_info in &entry.processes {
                if !owned_by_pid.iter().any(|(_, p)| p.pid == proc_info.pid) {
                    owned_by_pid.push((&entry.socket, proc_info));
                }
            }
        }
    }

    if owned_by_pid.len() > 1 {
        owned_by_pid.sort_by_key(|(_, p)| p.pid);
        let mut msg = format!(
            "Refusing to kill by port :{port}: {} distinct PIDs match:",
            owned_by_pid.len()
        );
        for (sock, proc_info) in &owned_by_pid {
            let proto = match sock.protocol {
                Protocol::Tcp4 => "TCP4",
                Protocol::Tcp6 => "TCP6",
            };
            let detail = proc_info
                .systemd_unit
                .as_deref()
                .unwrap_or(proc_info.cmdline.as_str());
            msg.push_str(&format!(
                "\n  PID {} ({}) — {} {}:{} inode {} — {}",
                proc_info.pid,
                proc_info.comm,
                proto,
                sock.local_addr,
                sock.port,
                sock.inode,
                truncate(detail, 42)
            ));
        }
        msg.push_str("\nSpecify a target PID with: portwatch-cli kill <PID>");
        return Err(msg);
    }

    let Some((socket, proc_info)) = owned_by_pid.into_iter().next() else {
        let inode_list = unowned_inodes
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Listener on port :{port} (inode {inode_list}) is not owned/readable by current user."
        ));
    };

    let Some(start_time) = proc_info.start_time else {
        return Err(format!(
            "Could not read start_time from /proc/{}/stat for port :{port}.",
            proc_info.pid
        ));
    };

    Ok(VerifiedTarget {
        pid: proc_info.pid,
        start_time,
        inode: socket.inode,
        systemd_unit: proc_info.systemd_unit.clone(),
    })
}

fn resolve_target_by_pid(pid: u32) -> VerifiedTarget {
    let (_, _, start_time) = read_stat_fields(pid).unwrap_or_else(|| {
        eprintln!("Unable to read /proc/{pid}/stat (process does not exist or is unreadable).");
        process::exit(1);
    });

    let inode = scan_listening_ports()
        .ok()
        .and_then(|snap| {
            snap.entries
                .into_iter()
                .find(|e| e.processes.iter().any(|p| p.pid == pid))
                .map(|e| e.socket.inode)
        })
        .unwrap_or(0);

    let systemd_unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|cg| parse_systemd_unit(&cg));

    VerifiedTarget {
        pid,
        start_time,
        inode,
        systemd_unit,
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

fn print_help() {
    println!("portwatch-cli — inspect and safely terminate listening TCP ports\n");
    println!("USAGE:");
    println!("  portwatch-cli [list] [--json]               List all listening TCP4/TCP6 sockets");
    println!("  portwatch-cli --port <PORT> [--json]        Filter listeners by port number");
    println!("  portwatch-cli kill --port <PORT> [--force]  Terminate listener on <PORT> with verified identity");
    println!("  portwatch-cli kill <PID> [--start-time <TICKS> --inode <INODE>] [--force]");
}

#[cfg(test)]
mod tests {
    use super::*;
    use portwatch_core::{ListenerSocket, PortEntry, ProcessInfo};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn fake_socket(protocol: Protocol, port: u16, inode: u64) -> ListenerSocket {
        let local_addr = match protocol {
            Protocol::Tcp4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Protocol::Tcp6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        ListenerSocket {
            protocol,
            local_addr,
            port,
            uid: 1000,
            inode,
            bind_scope: BindScope::Loopback,
        }
    }

    fn fake_proc(pid: u32, comm: &str, start_time: Option<u64>) -> ProcessInfo {
        ProcessInfo {
            pid,
            comm: comm.to_string(),
            cmdline: format!("{comm} --serve"),
            exe: None,
            cwd: None,
            parent_chain: vec![],
            systemd_unit: None,
            start_time,
        }
    }

    #[test]
    fn resolve_port_refuses_multiple_distinct_pids_and_lists_them() {
        let snap = ScanSnapshot {
            entries: vec![
                PortEntry {
                    socket: fake_socket(Protocol::Tcp4, 8080, 1001),
                    processes: vec![fake_proc(2222, "worker-b", Some(200))],
                },
                PortEntry {
                    socket: fake_socket(Protocol::Tcp6, 8080, 1002),
                    processes: vec![fake_proc(1111, "worker-a", Some(100))],
                },
            ],
            has_unowned_sockets: false,
        };

        let err = resolve_port_from_snapshot(&snap, 8080)
            .expect_err("must refuse when more than one PID matches");
        assert!(err.contains("2 distinct PIDs"), "got: {err}");
        assert!(err.contains("PID 1111"), "got: {err}");
        assert!(err.contains("worker-a"), "got: {err}");
        assert!(err.contains("PID 2222"), "got: {err}");
        assert!(err.contains("worker-b"), "got: {err}");
    }

    #[test]
    fn resolve_port_allows_single_pid_across_tcp4_and_tcp6() {
        let snap = ScanSnapshot {
            entries: vec![
                PortEntry {
                    socket: fake_socket(Protocol::Tcp4, 3000, 5001),
                    processes: vec![fake_proc(4242, "devsrv", Some(999))],
                },
                PortEntry {
                    socket: fake_socket(Protocol::Tcp6, 3000, 5002),
                    processes: vec![fake_proc(4242, "devsrv", Some(999))],
                },
            ],
            has_unowned_sockets: false,
        };

        let target = resolve_port_from_snapshot(&snap, 3000).expect("single PID must succeed");
        assert_eq!(target.pid, 4242);
        assert_eq!(target.start_time, 999);
        assert_eq!(target.inode, 5001);
    }

    #[test]
    fn resolve_port_errors_on_missing_or_unowned_listener() {
        let empty = ScanSnapshot {
            entries: vec![],
            has_unowned_sockets: false,
        };
        assert!(resolve_port_from_snapshot(&empty, 9000)
            .unwrap_err()
            .contains("No listening socket"));

        let unowned = ScanSnapshot {
            entries: vec![PortEntry {
                socket: fake_socket(Protocol::Tcp4, 9000, 7777),
                processes: vec![],
            }],
            has_unowned_sockets: true,
        };
        assert!(resolve_port_from_snapshot(&unowned, 9000)
            .unwrap_err()
            .contains("7777"));
    }

    #[test]
    fn resolve_port_refuses_single_inode_shared_by_multiple_pids() {
        let shared = ScanSnapshot {
            entries: vec![PortEntry {
                socket: fake_socket(Protocol::Tcp4, 8081, 4444),
                processes: vec![
                    fake_proc(3001, "parent", Some(10)),
                    fake_proc(3002, "child", Some(11)),
                ],
            }],
            has_unowned_sockets: false,
        };
        let err = resolve_port_from_snapshot(&shared, 8081)
            .expect_err("shared socket inode must refuse ambiguous kill --port");
        assert!(err.contains("2 distinct PIDs"), "got: {err}");
        assert!(err.contains("PID 3001"), "got: {err}");
        assert!(err.contains("PID 3002"), "got: {err}");
    }

    #[test]
    fn parse_kill_args_accepts_pid_with_start_time_and_inode() {
        let args: Vec<String> = [
            "4321",
            "--start-time",
            "987654",
            "--inode",
            "12345",
            "--force",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let req = parse_kill_args(&args).expect("valid args");
        assert_eq!(
            req,
            KillRequest::ByPid {
                pid: 4321,
                start_time: Some(987654),
                inode: Some(12345),
                signal: TerminationSignal::Kill,
            }
        );
    }

    #[test]
    fn parse_kill_args_rejects_partial_or_port_combined_identity_flags() {
        let only_start: Vec<String> = ["4321", "--start-time", "987654"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(parse_kill_args(&only_start)
            .unwrap_err()
            .contains("must be supplied together"));

        let port_with_inode: Vec<String> = ["--port", "8080", "--inode", "12345"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(parse_kill_args(&port_with_inode)
            .unwrap_err()
            .contains("only be used with <PID>"));

        let equals_syntax: Vec<String> = ["4321", "--start-time=100", "--inode=200"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            parse_kill_args(&equals_syntax).expect("equals syntax"),
            KillRequest::ByPid {
                pid: 4321,
                start_time: Some(100),
                inode: Some(200),
                signal: TerminationSignal::Term,
            }
        );
    }
}
