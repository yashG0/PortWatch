use portwatch_core::scan_listening_ports;
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

#[test]
fn cli_verifies_pid_start_time_and_inode_against_child_process() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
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
        .expect("spawn python child");
    let child_pid = child.id();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut found = None;
        for _ in 0..40 {
            if let Ok(snap) = scan_listening_ports() {
                if let Some(e) = snap.entries.into_iter().find(|e| {
                    e.socket.port == port && e.processes.iter().any(|p| p.pid == child_pid)
                }) {
                    found = Some(e);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let entry = found.expect("child socket visible");
        let real_start = entry
            .processes
            .into_iter()
            .find(|p| p.pid == child_pid)
            .expect("child process present")
            .start_time
            .expect("start_time");
        let real_inode = entry.socket.inode;
        let bin = env!("CARGO_BIN_EXE_portwatch-cli");

        let bad_start = Command::new(bin)
            .args([
                "kill",
                &child_pid.to_string(),
                "--start-time",
                &real_start.wrapping_add(1).to_string(),
                "--inode",
                &real_inode.to_string(),
            ])
            .output()
            .expect("run cli");
        assert!(!bad_start.status.success());
        assert!(
            String::from_utf8_lossy(&bad_start.stderr).contains("identity mismatch"),
            "stderr: {}",
            String::from_utf8_lossy(&bad_start.stderr)
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "child must survive bad start_time"
        );

        let bad_inode = Command::new(bin)
            .args([
                "kill",
                &child_pid.to_string(),
                "--start-time",
                &real_start.to_string(),
                "--inode",
                &real_inode.wrapping_add(1).to_string(),
            ])
            .output()
            .expect("run cli");
        assert!(!bad_inode.status.success());
        assert!(
            String::from_utf8_lossy(&bad_inode.stderr).contains("identity mismatch"),
            "stderr: {}",
            String::from_utf8_lossy(&bad_inode.stderr)
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "child must survive bad inode"
        );

        let ok = Command::new(bin)
            .args([
                "kill",
                &child_pid.to_string(),
                "--start-time",
                &real_start.to_string(),
                "--inode",
                &real_inode.to_string(),
            ])
            .output()
            .expect("run cli");
        assert!(
            ok.status.success(),
            "expected success, stderr: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }));

    let _ = child.kill();
    let _ = child.wait();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}
