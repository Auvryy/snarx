use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sandbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_snarx-sandbox")
}

fn sandbox_supported_on_host() -> bool {
    let probe = Command::new(sandbox_bin()).arg("--probe").output();
    let Ok(out) = probe else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    // Also verify unprivileged bwrap actually executes in this environment (e.g., not nested in a restricted container)
    let smoke = Command::new(sandbox_bin())
        .args(["--profile", "strict", "--", "/usr/bin/true"])
        .output();
    matches!(smoke, Ok(res) if res.status.success())
}

#[test]
fn workspace_profile_blocks_outside_secret_read_and_allows_workspace_write() {
    if !sandbox_supported_on_host() {
        eprintln!("SKIP: unprivileged bwrap sandbox not supported on this host");
        return;
    }

    let ws = TempDirGuard::new("snarx-ws");
    let outside = TempDirGuard::new("snarx-outside");
    let secret_file = outside.path.join("secret.txt");
    fs::write(&secret_file, "TOP_SECRET_DEMO_VALUE").expect("write outside secret");

    // Attempt to read outside secret file inside sandbox -> must fail
    let read_outside = Command::new(sandbox_bin())
        .args([
            "--profile",
            "workspace",
            "--workspace",
            ws.path.to_str().unwrap(),
            "--",
            "/usr/bin/cat",
            secret_file.to_str().unwrap(),
        ])
        .output()
        .expect("run sandbox");
    assert!(
        !read_outside.status.success(),
        "sandboxed process unexpectedly read outside file"
    );
    assert!(
        !String::from_utf8_lossy(&read_outside.stdout).contains("TOP_SECRET_DEMO_VALUE"),
        "outside secret leaked to stdout"
    );

    // Writing inside workspace -> must succeed
    let target_file = ws.path.join("allowed.txt");
    let write_inside = Command::new(sandbox_bin())
        .args([
            "--profile",
            "workspace",
            "--workspace",
            ws.path.to_str().unwrap(),
            "--",
            "/usr/bin/sh",
            "-c",
            "echo ok > allowed.txt",
        ])
        .output()
        .expect("run sandbox write");
    assert!(write_inside.status.success(), "workspace write failed");
    assert_eq!(
        fs::read_to_string(&target_file).expect("read written file").trim(),
        "ok"
    );
}

#[test]
fn readonly_profile_allows_read_but_blocks_workspace_writes() {
    if !sandbox_supported_on_host() {
        eprintln!("SKIP: unprivileged bwrap sandbox not supported on this host");
        return;
    }

    let ws = TempDirGuard::new("snarx-ro");
    let data_file = ws.path.join("readme.txt");
    fs::write(&data_file, "READONLY_CONTENT").expect("write readme");

    let read_res = Command::new(sandbox_bin())
        .args([
            "--profile",
            "readonly",
            "--workspace",
            ws.path.to_str().unwrap(),
            "--",
            "/usr/bin/cat",
            data_file.to_str().unwrap(),
        ])
        .output()
        .expect("run readonly cat");
    assert!(read_res.status.success());
    assert_eq!(String::from_utf8_lossy(&read_res.stdout), "READONLY_CONTENT");

    let write_res = Command::new(sandbox_bin())
        .args([
            "--profile",
            "readonly",
            "--workspace",
            ws.path.to_str().unwrap(),
            "--",
            "/usr/bin/sh",
            "-c",
            "echo tampered > readme.txt",
        ])
        .output()
        .expect("run readonly write");
    assert!(
        !write_res.status.success(),
        "readonly profile allowed write to workspace!"
    );
    assert_eq!(
        fs::read_to_string(&data_file).expect("verify unmodified"),
        "READONLY_CONTENT"
    );
}

#[test]
fn clearenv_scrubs_ambient_api_keys_from_sandboxed_process() {
    if !sandbox_supported_on_host() {
        eprintln!("SKIP: unprivileged bwrap sandbox not supported on this host");
        return;
    }

    let fake_openai = ["sk", "sandboxtest1234567890"].join("-");
    let fake_aws = ["AKIA", "SANDBOXTEST12345"].join("");

    let out = Command::new(sandbox_bin())
        .env("OPENAI_API_KEY", &fake_openai)
        .env("AWS_SECRET_ACCESS_KEY", &fake_aws)
        .args([
            "--profile",
            "strict",
            "--",
            "/usr/bin/sh",
            "-c",
            "printf '%s|%s' \"$OPENAI_API_KEY\" \"$AWS_SECRET_ACCESS_KEY\"",
        ])
        .output()
        .expect("run env check");

    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "|");
}

#[test]
fn default_no_net_blocks_outbound_tcp_connections() {
    if !sandbox_supported_on_host() {
        eprintln!("SKIP: unprivileged bwrap sandbox not supported on this host");
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let port = listener.local_addr().expect("local addr").port();

    let py_or_node = Command::new("/usr/bin/node")
        .arg("-v")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !py_or_node {
        eprintln!("SKIP: /usr/bin/node not available for socket test");
        return;
    }

    let script = format!(
        "const net=require('node:net');const s=net.connect({port},'127.0.0.1',()=>process.exit(0));s.on('error',()=>process.exit(42));setTimeout(()=>process.exit(43),1500);"
    );

    let out = Command::new(sandbox_bin())
        .args(["--profile", "strict", "--", "/usr/bin/node", "-e", &script])
        .output()
        .expect("run socket escape test");

    assert!(
        !out.status.success(),
        "sandboxed process unexpectedly connected to host 127.0.0.1:{port}!"
    );
}

#[test]
fn refuses_root_and_symlink_to_etc_as_workspace() {
    let root_res = Command::new(sandbox_bin())
        .args(["--profile", "workspace", "--workspace", "/", "--", "/usr/bin/true"])
        .output()
        .expect("run root workspace check");
    assert_eq!(root_res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&root_res.stderr).contains("Refusing to mount"));

    let ws = TempDirGuard::new("snarx-symlink-ws");
    let link_path = ws.path.join("etc-link");
    std::os::unix::fs::symlink("/etc", &link_path).expect("create symlink to /etc");

    let sym_res = Command::new(sandbox_bin())
        .args([
            "--profile",
            "readonly",
            "--workspace",
            link_path.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ])
        .output()
        .expect("run symlink workspace check");
    assert_eq!(sym_res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&sym_res.stderr).contains("Refusing to mount"));
}
