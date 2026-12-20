use std::{path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GIT_COMMIT");

    if let Some(git_dir) = git_stdout(&["rev-parse", "--git-dir"]) {
        for rel in ["HEAD", "index", "packed-refs"] {
            let p = Path::new(&git_dir).join(rel);
            if p.exists() {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }

    let commit = detect_git_commit();
    let pkg_version = env!("CARGO_PKG_VERSION");
    let long_version = format!("{pkg_version} ({commit})");

    println!("cargo:rustc-env=RADDY_AGENT_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=RADDY_AGENT_LONG_VERSION={long_version}");
}

fn detect_git_commit() -> String {
    if let Ok(raw) = std::env::var("GIT_COMMIT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
            return sanitize_token(trimmed);
        }
    }

    if let Some(sha) = git_stdout(&["rev-parse", "--short=12", "HEAD"]) {
        let dirty = Command::new("git")
            .args(["status", "--porcelain", "--untracked-files=no"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .is_some_and(|out| !String::from_utf8_lossy(&out.stdout).trim().is_empty());
        let clean_sha = sanitize_token(&sha);
        if dirty && !clean_sha.ends_with("-dirty") {
            return format!("{clean_sha}-dirty");
        }
        return clean_sha;
    }

    "unknown".to_owned()
}

fn git_stdout(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn sanitize_token(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if filtered.is_empty() {
        "unknown".to_owned()
    } else {
        filtered
    }
}
