use portwatch_core::{
    scan_listening_ports, terminate_process_safely, BindScope, Protocol, SignalOutcome,
    TerminationSignal,
};
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        Some("kill") => handle_kill(&args[1..]),
        Some("--port") | Some("-p") => {
            let port: u16 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| {
                    eprintln!("Usage: portwatch-cli --port <PORT>");
                    process::exit(2);
                });
            list_ports(Some(port));
        }
        None | Some("list") => list_ports(None),
        Some("--help") | Some("-h") => print_help(),
        Some(other) => {
            eprintln!("Unknown command: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn list_ports(filter_port: Option<u16>) {
    let snapshot = match scan_listening_ports() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to scan /proc: {e}");
            process::exit(1);
        }
    };

    println!(
        "{:<6} {:<7} {:<24} {:<10} {:<8} {:<18} {}",
        "PROTO", "PORT", "ADDRESS", "SCOPE", "PID", "PROCESS", "UNIT / CMD"
    );
    println!("{}", "-".repeat(92));

    for entry in snapshot.entries {
        if let Some(target) = filter_port {
            if entry.socket.port != target {
                continue;
            }
        }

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
        println!("\nNote: Some listeners belong to other users (run with sudo to inspect all PIDs).");
    }
}

fn handle_kill(args: &[String]) {
    let pid: u32 = args
        .first()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            eprintln!("Usage: portwatch-cli kill <PID> [--force]");
            process::exit(2);
        });

    let force = args.iter().any(|a| a == "--force" || a == "-9");
    let sig = if force {
        TerminationSignal::Kill
    } else {
        TerminationSignal::Term
    };

    match terminate_process_safely(pid, sig) {
        SignalOutcome::Sent => println!("Sent {:?} safely via pidfd to PID {pid}.", sig),
        SignalOutcome::AlreadyExited => {
            eprintln!("PID {pid} already exited before signal could be delivered.");
            process::exit(1);
        }
        SignalOutcome::PermissionDenied => {
            eprintln!("Permission denied sending signal to PID {pid}.");
            process::exit(1);
        }
        SignalOutcome::Failed(err) => {
            eprintln!("Failed to signal PID {pid} (errno {err}).");
            process::exit(1);
        }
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
    println!("  portwatch-cli [list]              List all listening TCP4/TCP6 sockets");
    println!("  portwatch-cli --port <PORT>       Filter listeners by port number");
    println!("  portwatch-cli kill <PID> [--force] Send SIGTERM (or SIGKILL) via pidfd");
}
