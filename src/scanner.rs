use crate::rules::{Finding, RuleEngine, Severity};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};
use std::time::Instant;
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub target: String,
    pub files_scanned: usize,
    pub duration_ms: u128,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub total_findings: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

pub fn scan_path(target: &Path) -> Result<ScanReport, String> {
    if !target.exists() {
        return Err(format!("Path does not exist: {}", target.display()));
    }

    let start = Instant::now();
    let engine = RuleEngine::new();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;

    if target.is_file() {
        files_scanned += 1;
        scan_single_file(target, target, &engine, &mut findings);
    } else {
        let walker = WalkDir::new(target)
            .follow_links(false)
            .into_iter()
            .filter_entry(should_descend);

        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel_path = path.strip_prefix(target).unwrap_or(path);
            if is_target_file(rel_path) {
                files_scanned += 1;
                scan_single_file(path, rel_path, &engine, &mut findings);
            }
        }
    }

    // Deduplicate identical (rule_id, file, line) entries
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert((f.rule_id.clone(), f.file.clone(), f.line)));

    // Sort by severity descending (Critical -> High -> Medium), then file, line, rule_id
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let total_findings = findings.len();

    Ok(ScanReport {
        summary: ScanSummary {
            target: target.display().to_string(),
            files_scanned,
            duration_ms: start.elapsed().as_millis(),
            critical,
            high,
            medium,
            total_findings,
        },
        findings,
    })
}

fn scan_single_file(
    full_path: &Path,
    display_path: &Path,
    engine: &RuleEngine,
    findings: &mut Vec<Finding>,
) {
    if is_in_git_hooks(display_path) {
        let is_exec = is_executable_file(full_path);
        if let Some(hook_finding) = engine.check_git_hook(display_path, is_exec) {
            findings.push(hook_finding);
        }
    }

    if let Ok(content) = fs::read_to_string(full_path) {
        let is_vscode_tasks = is_vscode_tasks_file(display_path);
        let is_mcp_or_tasks = is_vscode_tasks || is_mcp_config_file(display_path);
        let file_findings =
            engine.scan_content(display_path, &content, is_mcp_or_tasks, is_vscode_tasks);
        findings.extend(file_findings);
    }
}

fn should_descend(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    let path = entry.path();
    if let Some(parent) = path.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some(".git") {
            return entry.file_name().to_str() == Some("hooks");
        }
    }
    true
}

pub fn is_target_file(rel_path: &Path) -> bool {
    let file_name = match rel_path.file_name().and_then(|n| n.to_str()) {
        Some(name) => name,
        None => return false,
    };

    // Inside .git/hooks/* (skip .sample templates)
    if is_in_git_hooks(rel_path) {
        return !file_name.ends_with(".sample");
    }

    // Exact AI rules & MCP config filenames
    if matches!(
        file_name,
        ".cursorrules"
            | ".clinerules"
            | ".windsurfrules"
            | "CLAUDE.md"
            | "AGENTS.md"
            | "GEMINI.md"
            | "mcp.json"
            | ".mcp.json"
            | "claude_desktop_config.json"
            | "skills.sh"
    ) {
        return true;
    }

    // *.skill files
    if rel_path.extension().and_then(|e| e.to_str()) == Some("skill") {
        return true;
    }

    // Specific relative paths: .github/copilot-instructions.md, .vscode/settings.json, .vscode/tasks.json
    if let Some(parent_name) = rel_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        if (parent_name == ".github" && file_name == "copilot-instructions.md")
            || (parent_name == ".vscode"
                && matches!(file_name, "settings.json" | "tasks.json"))
        {
            return true;
        }
    }

    // Everything inside .claude/, .cursor/, .agent/, .agents/
    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            if let Component::Normal(dir) = comp {
                if let Some(dir_str) = dir.to_str() {
                    if matches!(dir_str, ".claude" | ".cursor" | ".agent" | ".agents") {
                        return true;
                    }
                }
            }
        }
    }

    false
}

fn is_in_git_hooks(path: &Path) -> bool {
    let comps: Vec<&str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();

    for window in comps.windows(2) {
        if window[0] == ".git" && window[1] == "hooks" {
            return comps.len() >= 3;
        }
    }
    false
}

fn is_mcp_config_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("mcp.json" | ".mcp.json" | "claude_desktop_config.json")
    )
}

fn is_vscode_tasks_file(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("tasks.json")
        && path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some(".vscode")
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(_path: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target_file_matching() {
        assert!(is_target_file(Path::new(".cursorrules")));
        assert!(is_target_file(Path::new("sub/CLAUDE.md")));
        assert!(is_target_file(Path::new(".github/copilot-instructions.md")));
        assert!(is_target_file(Path::new(".claude/settings.json")));
        assert!(is_target_file(Path::new(".cursor/rules/foo.mdc")));
        assert!(is_target_file(Path::new(".agent/workflows/test.md")));
        assert!(is_target_file(Path::new(".agents/foo.txt")));
        assert!(is_target_file(Path::new("mcp.json")));
        assert!(is_target_file(Path::new(".mcp.json")));
        assert!(is_target_file(Path::new("custom.skill")));
        assert!(is_target_file(Path::new(".vscode/tasks.json")));
        assert!(is_target_file(Path::new(".vscode/settings.json")));
        assert!(is_target_file(Path::new(".git/hooks/post-checkout")));

        assert!(!is_target_file(Path::new(".git/hooks/pre-commit.sample")));
        assert!(!is_target_file(Path::new("src/main.rs")));
        assert!(!is_target_file(Path::new("README.md")));
    }
}
