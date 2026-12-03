use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    Strict,
    Workspace,
    ReadOnly,
}

impl SandboxProfile {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "strict" => Some(Self::Strict),
            "workspace" => Some(Self::Workspace),
            "readonly" => Some(Self::ReadOnly),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct EnvProbe {
    pub landlock_enabled: bool,
    pub userns_allowed: bool,
    pub bwrap_path: Option<PathBuf>,
}

impl EnvProbe {
    pub fn is_ready(&self) -> bool {
        self.landlock_enabled && self.userns_allowed && self.bwrap_path.is_some()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SandboxConfig {
    pub profile: SandboxProfile,
    pub workspace: PathBuf,
    pub allow_net: bool,
    pub command: OsString,
    pub args: Vec<OsString>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParsedAction {
    Probe,
    Run(SandboxConfig),
}

fn find_bwrap_in_path() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("SNARX_BWRAP_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
            return None;
        }
    }

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join("bwrap");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn probe_environment() -> EnvProbe {
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let landlock_enabled = lsm.split(',').any(|entry| entry.trim() == "landlock");

    // On Arch linux-hardened, unprivileged_userns_clone may be 0; if absent, default is allowed.
    let userns_allowed = match fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        Ok(val) => val.trim() != "0",
        Err(_) => true,
    };

    let bwrap_path = find_bwrap_in_path();

    EnvProbe {
        landlock_enabled,
        userns_allowed,
        bwrap_path,
    }
}

fn print_remediation(probe: &EnvProbe) {
    eprintln!(
        "snarx-sandbox: FAIL-CLOSED — kernel/runtime containment prerequisites not met (landlock={}, userns={}, bwrap={}).",
        probe.landlock_enabled,
        probe.userns_allowed,
        probe.bwrap_path.is_some()
    );
    if !probe.landlock_enabled {
        eprintln!(
            "  - Landlock LSM is not active in /sys/kernel/security/lsm. Boot a Linux >= 5.13 kernel with landlock enabled."
        );
    }
    if !probe.userns_allowed {
        eprintln!(
            "  - Unprivileged user namespaces are disabled. Enable with: sudo sysctl -w kernel.unprivileged_userns_clone=1"
        );
    }
    if probe.bwrap_path.is_none() {
        eprintln!(
            "  - Bubblewrap (`bwrap`) was not found on PATH. Install `bubblewrap` (e.g., `sudo pacman -S bubblewrap` or `sudo apt install bubblewrap`)."
        );
    }
}

pub fn validate_workspace_path(canonical: &Path, home: Option<&Path>) -> Result<(), String> {
    if canonical == Path::new("/") {
        return Err("Refusing to mount `/` as sandbox workspace".to_string());
    }
    for sys_root in ["/etc", "/root", "/proc", "/sys", "/dev"] {
        let p = Path::new(sys_root);
        if canonical == p || canonical.starts_with(p) {
            return Err(format!(
                "Refusing to mount system path \"{}\" as sandbox workspace",
                canonical.display()
            ));
        }
    }
    if let Some(home_dir) = home {
        if canonical == home_dir {
            return Err(format!(
                "Refusing to mount home directory \"{}\" as sandbox workspace",
                canonical.display()
            ));
        }
        for cred_dir in [".ssh", ".aws", ".gnupg", ".kube", ".docker"] {
            let cred_path = home_dir.join(cred_dir);
            if canonical == cred_path || canonical.starts_with(&cred_path) {
                return Err(format!(
                    "Refusing to mount credential directory \"{}\" as sandbox workspace",
                    canonical.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn parse_args<I>(args: I) -> Result<ParsedAction, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();
    let raw: Vec<OsString> = iter.collect();

    if raw.len() == 1 && raw[0] == "--probe" {
        return Ok(ParsedAction::Probe);
    }

    let sep_pos = raw.iter().position(|a| a == "--").ok_or_else(|| {
        "Usage: snarx-sandbox [--probe] | [--profile strict|workspace|readonly] [--workspace <dir>] [--allow-net] -- <cmd> [args...]".to_string()
    })?;

    let flags = &raw[..sep_pos];
    let cmd_slice = &raw[sep_pos + 1..];
    if cmd_slice.is_empty() {
        return Err("Missing command after `--`".to_string());
    }

    let mut profile = SandboxProfile::Workspace;
    let mut workspace: Option<PathBuf> = None;
    let mut allow_net = false;

    let mut i = 0;
    while i < flags.len() {
        let flag = flags[i].to_string_lossy();
        match flag.as_ref() {
            "--profile" => {
                let next = flags
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --profile".to_string())?;
                let next_str = next.to_string_lossy();
                profile = SandboxProfile::from_str(&next_str).ok_or_else(|| {
                    format!("Invalid --profile \"{next_str}\" (expected strict, workspace, or readonly)")
                })?;
                i += 2;
            }
            "--workspace" => {
                let next = flags
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --workspace".to_string())?;
                workspace = Some(PathBuf::from(next));
                i += 2;
            }
            "--allow-net" => {
                allow_net = true;
                i += 1;
            }
            other => {
                return Err(format!("Unknown flag \"{other}\""));
            }
        }
    }

    let resolved_workspace = match workspace {
        Some(dir) => dir,
        None => env::current_dir().map_err(|e| format!("Failed to resolve cwd: {e}"))?,
    };

    let canonical_workspace = if profile == SandboxProfile::Strict {
        resolved_workspace
    } else {
        let canonical = fs::canonicalize(&resolved_workspace).map_err(|e| {
            format!(
                "Workspace \"{}\" is invalid or inaccessible: {e}",
                resolved_workspace.display()
            )
        })?;
        let home_dir = env::var_os("HOME").map(PathBuf::from);
        validate_workspace_path(&canonical, home_dir.as_deref())?;
        canonical
    };

    Ok(ParsedAction::Run(SandboxConfig {
        profile,
        workspace: canonical_workspace,
        allow_net,
        command: cmd_slice[0].clone(),
        args: cmd_slice[1..].to_vec(),
    }))
}

fn push_os(out: &mut Vec<OsString>, s: &str) {
    out.push(OsString::from(s));
}

fn push_ro_bind_try(out: &mut Vec<OsString>, path: &str) {
    push_os(out, "--ro-bind-try");
    push_os(out, path);
    push_os(out, path);
}

pub fn build_bwrap_args(config: &SandboxConfig) -> Vec<OsString> {
    let mut args = Vec::<OsString>::new();

    push_os(&mut args, "--unshare-all");
    if config.allow_net {
        push_os(&mut args, "--share-net");
    }
    push_os(&mut args, "--die-with-parent");
    push_os(&mut args, "--new-session");

    // Scrub ambient credentials (OPENAI_API_KEY, AWS_*, GITHUB_TOKEN, etc.)
    push_os(&mut args, "--clearenv");
    for key in ["PATH", "LANG", "LC_ALL", "TERM", "NODE_ENV"] {
        if let Ok(val) = env::var(key) {
            push_os(&mut args, "--setenv");
            push_os(&mut args, key);
            args.push(OsString::from(val));
        }
    }
    push_os(&mut args, "--setenv");
    push_os(&mut args, "HOME");
    push_os(&mut args, "/home/snarx");

    // Minimal read-only OS runtime mounts (never /home, never /etc/shadow)
    for sys_dir in ["/usr", "/bin", "/lib", "/lib64", "/sbin"] {
        push_ro_bind_try(&mut args, sys_dir);
    }

    for etc_entry in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/ssl",
        "/etc/ca-certificates",
    ] {
        push_ro_bind_try(&mut args, etc_entry);
    }

    push_os(&mut args, "--proc");
    push_os(&mut args, "/proc");
    push_os(&mut args, "--dev");
    push_os(&mut args, "/dev");
    push_os(&mut args, "--tmpfs");
    push_os(&mut args, "/tmp");
    push_os(&mut args, "--tmpfs");
    push_os(&mut args, "/home/snarx");

    match config.profile {
        SandboxProfile::Strict => {
            push_os(&mut args, "--chdir");
            push_os(&mut args, "/tmp");
        }
        SandboxProfile::ReadOnly => {
            push_os(&mut args, "--ro-bind");
            args.push(config.workspace.as_os_str().to_os_string());
            args.push(config.workspace.as_os_str().to_os_string());
            push_os(&mut args, "--chdir");
            args.push(config.workspace.as_os_str().to_os_string());
        }
        SandboxProfile::Workspace => {
            push_os(&mut args, "--bind");
            args.push(config.workspace.as_os_str().to_os_string());
            args.push(config.workspace.as_os_str().to_os_string());
            push_os(&mut args, "--chdir");
            args.push(config.workspace.as_os_str().to_os_string());
        }
    }

    push_os(&mut args, "--");
    args.push(config.command.clone());
    args.extend(config.args.iter().cloned());

    args
}

fn main() -> ExitCode {
    let action = match parse_args(env::args_os()) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("snarx-sandbox: {msg}");
            return ExitCode::from(2);
        }
    };

    let probe = probe_environment();

    if action == ParsedAction::Probe {
        println!(
            "{{\"landlock\":{},\"unprivileged_userns\":{},\"bwrap\":{}}}",
            probe.landlock_enabled,
            probe.userns_allowed,
            probe.bwrap_path.is_some()
        );
        if !probe.is_ready() {
            print_remediation(&probe);
            return ExitCode::from(2);
        }
        return ExitCode::SUCCESS;
    }

    if !probe.is_ready() {
        print_remediation(&probe);
        return ExitCode::from(2);
    }

    let bwrap_path = match probe.bwrap_path {
        Some(p) => p,
        None => return ExitCode::from(2),
    };

    let ParsedAction::Run(config) = action else {
        return ExitCode::from(2);
    };

    let bwrap_args = build_bwrap_args(&config);
    let err = Command::new(Path::new(&bwrap_path)).args(&bwrap_args).exec();
    eprintln!("snarx-sandbox: failed to exec {}: {err}", bwrap_path.display());
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn probe_runs_without_panicking() {
        let _ = probe_environment();
    }

    #[test]
    fn parses_probe_and_run_profiles() {
        let probe_action = parse_args(os(&["snarx-sandbox", "--probe"])).expect("probe");
        assert_eq!(probe_action, ParsedAction::Probe);

        let strict = parse_args(os(&[
            "snarx-sandbox",
            "--profile",
            "strict",
            "--",
            "node",
            "-v",
        ]))
        .expect("strict");
        match strict {
            ParsedAction::Run(cfg) => {
                assert_eq!(cfg.profile, SandboxProfile::Strict);
                assert!(!cfg.allow_net);
                assert_eq!(cfg.command, OsString::from("node"));
                assert_eq!(cfg.args, os(&["-v"]));
            }
            ParsedAction::Probe => panic!("expected Run"),
        }

        assert!(parse_args(os(&["snarx-sandbox", "--profile", "bogus", "--", "ls"])).is_err());
        assert!(parse_args(os(&["snarx-sandbox", "--"])).is_err());
    }

    #[test]
    fn builds_fail_closed_bwrap_args_without_net_by_default() {
        let cfg = SandboxConfig {
            profile: SandboxProfile::ReadOnly,
            workspace: PathBuf::from("/tmp/demo-ws"),
            allow_net: false,
            command: OsString::from("echo"),
            args: os(&["hi"]),
        };
        let args = build_bwrap_args(&cfg);
        assert!(args.contains(&OsString::from("--unshare-all")));
        assert!(!args.contains(&OsString::from("--share-net")));
        assert!(args.contains(&OsString::from("--clearenv")));
        assert!(args.contains(&OsString::from("--ro-bind")));
        assert!(!args.contains(&OsString::from("/etc/shadow")));
    }

    #[test]
    fn includes_share_net_only_when_allow_net_is_true() {
        let cfg = SandboxConfig {
            profile: SandboxProfile::Workspace,
            workspace: PathBuf::from("/tmp/demo-ws"),
            allow_net: true,
            command: OsString::from("echo"),
            args: vec![],
        };
        let args = build_bwrap_args(&cfg);
        assert!(args.contains(&OsString::from("--share-net")));
        assert!(args.contains(&OsString::from("--bind")));
    }

    #[test]
    fn rejects_dangerous_workspace_paths() {
        let fake_home = PathBuf::from("/tmp/snarx-fake-home");
        assert!(validate_workspace_path(Path::new("/"), Some(&fake_home)).is_err());
        assert!(validate_workspace_path(Path::new("/etc"), Some(&fake_home)).is_err());
        assert!(validate_workspace_path(Path::new("/etc/ssh"), Some(&fake_home)).is_err());
        assert!(validate_workspace_path(&fake_home, Some(&fake_home)).is_err());
        assert!(validate_workspace_path(&fake_home.join(".ssh"), Some(&fake_home)).is_err());
        assert!(validate_workspace_path(&fake_home.join(".aws/sso"), Some(&fake_home)).is_err());
        assert!(validate_workspace_path(Path::new("/tmp/demo-project"), Some(&fake_home)).is_ok());
    }
}
