use portwatch_core::{
    read_stat_fields, scan_listening_ports, terminate_and_confirm_exit, BindScope,
    ExitConfirmation, Protocol, TerminationSignal, VerifiedTarget,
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

        match &entry.process {
            Some(p) => {
                let detail = p
                    .systemd_unit
                    .as_deref()
                    .unwrap_or(p.cmdline.as_str());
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
            None => {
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
            }
        }
    }

    if snapshot.has_unowned_sockets {
        println!("\nNote: Some listeners belong to other users (inspect restricted PIDs with elevated privileges).");
    }
}

fn handle_kill(args: &[String]) {
    let force = args.iter().any(|a| a == "--force" || a == "-9");
    let sig = if force {
        TerminationSignal::Kill
    } else {
        TerminationSignal::Term
    };

    let mut port_arg: Option<u16> = None;
    let mut pid_arg: Option<u32> = None;
    let mut iter = args.iter().peekable();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--force" | "-9" => {}
            "--port" | "-p" => {
                let Some(val) = iter.next().and_then(|s| s.parse::<u16>().ok()) else {
                    eprintln!("Error: --port requires a valid TCP port number (1-65535).");
                    process::exit(2);
                };
                port_arg = Some(val);
            }
            other => {
                if let Some(val_str) = other.strip_prefix("--port=") {
                    let Ok(val) = val_str.parse::<u16>() else {
                        eprintln!("Error: invalid port in '{other}'.");
                        process::exit(2);
                    };
                    port_arg = Some(val);
                } else if pid_arg.is_none() {
                    let Ok(pid) = other.parse::<u32>() else {
                        eprintln!("Usage: portwatch-cli kill (<PID> | --port <PORT>) [--force]");
                        process::exit(2);
                    };
                    pid_arg = Some(pid);
                } else {
                    eprintln!("Unexpected argument: {other}");
                    process::exit(2);
                }
            }
        }
    }

    let target = match (port_arg, pid_arg) {
        (Some(_), Some(_)) => {
            eprintln!("Error: specify either <PID> or --port <PORT>, not both.");
            process::exit(2);
        }
        (None, None) => {
            eprintln!("Usage: portwatch-cli kill (<PID> | --port <PORT>) [--force]");
            process::exit(2);
        }
        (Some(port), None) => resolve_target_by_port(port),
        (None, Some(pid)) => resolve_target_by_pid(pid),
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

    let entry = snapshot
        .entries
        .into_iter()
        .find(|e| e.socket.port == port)
        .unwrap_or_else(|| {
            eprintln!("No listening socket found on port :{port}.");
            process::exit(1);
        });

    let proc_info = entry.process.unwrap_or_else(|| {
        eprintln!(
            "Listener on port :{port} (inode {}) is not owned/readable by current user.",
            entry.socket.inode
        );
        process::exit(1);
    });

    let start_time = proc_info.start_time.unwrap_or_else(|| {
        eprintln!(
            "Could not read start_time from /proc/{}/stat for port :{port}.",
            proc_info.pid
        );
        process::exit(1);
    });

    VerifiedTarget {
        pid: proc_info.pid,
        start_time,
        inode: entry.socket.inode,
        systemd_unit: proc_info.systemd_unit,
    }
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
                .find(|e| e.process.as_ref().map(|p| p.pid) == Some(pid))
                .map(|e| e.socket.inode)
        })
        .unwrap_or(0);

    VerifiedTarget {
        pid,
        start_time,
        inode,
        systemd_unit: None,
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
    println!("  portwatch-cli kill <PID> [--force]          Terminate <PID> using pidfd + start_time guards");
}
