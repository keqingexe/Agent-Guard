use crate::report;
use crate::scanner;
use colored::Colorize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn run_clone(
    repo_url: &str,
    target_dir: Option<PathBuf>,
    force: bool,
    json: bool,
    strict: bool,
) -> ExitCode {
    let dest = target_dir.unwrap_or_else(|| infer_repo_dir(repo_url));

    if dest.exists() {
        eprintln!(
            "agent-guard error: destination path already exists: {}",
            dest.display()
        );
        return ExitCode::from(2);
    }

    let temp_dir = make_temp_clone_dir();
    if !json {
        println!(
            "{} Cloning {} into quarantine ({})...",
            "→".cyan().bold(),
            repo_url.bold(),
            temp_dir.display().to_string().dimmed()
        );
    }

    let status = Command::new("git")
        .args([
            "clone",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            repo_url,
        ])
        .arg(&temp_dir)
        .status();

    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            let _ = fs::remove_dir_all(&temp_dir);
            eprintln!(
                "agent-guard error: `git clone` failed with exit code {:?}",
                s.code()
            );
            return ExitCode::from(2);
        }
        Err(err) => {
            let _ = fs::remove_dir_all(&temp_dir);
            eprintln!("agent-guard error: failed to execute `git`: {err}");
            return ExitCode::from(2);
        }
    }

    let scan_report = match scanner::scan_path(&temp_dir) {
        Ok(r) => r,
        Err(err) => {
            let _ = fs::remove_dir_all(&temp_dir);
            eprintln!("agent-guard error: failed to scan cloned repository: {err}");
            return ExitCode::from(2);
        }
    };

    if json {
        if let Err(err) = report::print_json(&scan_report) {
            let _ = fs::remove_dir_all(&temp_dir);
            eprintln!("agent-guard JSON serialization error: {err}");
            return ExitCode::from(2);
        }
    } else {
        report::print_human(&scan_report);
    }

    let is_blocked = if strict {
        scan_report.summary.critical + scan_report.summary.high + scan_report.summary.medium > 0
    } else {
        scan_report.summary.critical + scan_report.summary.high > 0
    };

    if is_blocked && !force {
        let _ = fs::remove_dir_all(&temp_dir);
        if !json {
            println!(
                "{} {}",
                "✖ CLONE BLOCKED:".on_red().bright_white().bold(),
                "High/Critical threats detected. Quarantined repository was deleted. Re-run with --force to override."
                    .red()
                    .bold()
            );
        }
        return ExitCode::from(1);
    }

    if let Err(err) = move_dir(&temp_dir, &dest) {
        let _ = fs::remove_dir_all(&temp_dir);
        eprintln!(
            "agent-guard error: failed to move repository to {}: {err}",
            dest.display()
        );
        return ExitCode::from(2);
    }

    if !json {
        if is_blocked && force {
            println!(
                "{} Repository moved to {} despite threats (--force enabled).",
                "⚠ WARNING:".yellow().bold(),
                dest.display().to_string().bold()
            );
        } else {
            println!(
                "{} Repository verified clean and cloned to {}",
                "✓".green().bold(),
                dest.display().to_string().green().bold()
            );
        }
    }

    ExitCode::SUCCESS
}

pub fn infer_repo_dir(repo_url: &str) -> PathBuf {
    let trimmed = repo_url.trim_end_matches('/');
    let last_segment = trimmed
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("repo");
    let stripped = last_segment.strip_suffix(".git").unwrap_or(last_segment);
    if stripped.is_empty() {
        PathBuf::from("repo")
    } else {
        PathBuf::from(stripped)
    }
}

fn make_temp_clone_dir() -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("agent-guard-{pid}-{nanos}"))
}

fn move_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Fallback for cross-device moves (e.g. /tmp on tmpfs -> /home on ext4)
            copy_dir_recursive(src, dst)?;
            fs::remove_dir_all(src)?;
            Ok(())
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
        } else {
            fs::copy(&src_path, &dst_path)?;
            if let Ok(meta) = fs::metadata(&src_path) {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_infer_repo_dir() {
        assert_eq!(
            infer_repo_dir("https://github.com/org/cool-repo.git"),
            PathBuf::from("cool-repo")
        );
        assert_eq!(
            infer_repo_dir("https://github.com/org/cool-repo/"),
            PathBuf::from("cool-repo")
        );
        assert_eq!(
            infer_repo_dir("git@github.com:org/my-agent.git"),
            PathBuf::from("my-agent")
        );
    }
}
