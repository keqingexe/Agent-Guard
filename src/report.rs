use crate::rules::Severity;
use crate::scanner::ScanReport;
use colored::Colorize;

pub fn print_json(report: &ScanReport) -> Result<(), serde_json::Error> {
    let json = serde_json::to_string_pretty(report)?;
    println!("{json}");
    Ok(())
}

pub fn print_human(report: &ScanReport) {
    let s = &report.summary;

    println!("{}", "══════════════════════════════════════════════════════════════".bright_black());
    println!(
        "{}  {}",
        "agent-guard".bold().bright_white(),
        "AI Coding Agent Security Scanner".dimmed()
    );
    println!("{}", "══════════════════════════════════════════════════════════════".bright_black());
    println!("  {:<15} {}", "Target:".bold(), s.target);
    println!("  {:<15} {}", "Files scanned:".bold(), s.files_scanned);
    println!("  {:<15} {} ms", "Duration:".bold(), s.duration_ms);
    println!(
        "  {:<15} {} {}  {} {}  {} {}",
        "Findings:".bold(),
        "CRITICAL".on_red().bright_white().bold(),
        s.critical.to_string().red().bold(),
        "HIGH".on_yellow().black().bold(),
        s.high.to_string().yellow().bold(),
        "MEDIUM".on_cyan().black().bold(),
        s.medium.to_string().cyan().bold(),
    );
    println!("{}", "──────────────────────────────────────────────────────────────".bright_black());

    if report.findings.is_empty() {
        println!(
            "\n  {} {}\n",
            "✓".green().bold(),
            "No threats detected. Target appears clean.".green().bold()
        );
        return;
    }

    println!();
    for finding in &report.findings {
        let badge = match finding.severity {
            Severity::Critical => format!(" {} ", finding.severity.as_str())
                .on_red()
                .bright_white()
                .bold(),
            Severity::High => format!(" {} ", finding.severity.as_str())
                .on_yellow()
                .black()
                .bold(),
            Severity::Medium => format!(" {} ", finding.severity.as_str())
                .on_cyan()
                .black()
                .bold(),
        };

        println!(
            "{} {}  {}:{}",
            badge,
            finding.rule_id.bold().bright_white(),
            finding.file.underline(),
            finding.line.to_string().bold()
        );
        println!("    {} {}", "Reason:".dimmed(), finding.description);
        println!("    {} {}", "Match: ".dimmed(), finding.snippet.bright_black());
        println!();
    }
}
