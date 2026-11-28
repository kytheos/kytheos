//! Minimal SARIF 2.1.0 output (for GitHub code scanning and other SARIF readers).
//!
//! One run, one tool driver, one rule per check id, and one result per check that needs
//! action. Checks that passed produce rules but no results.

use kytheos_core::{Check, Report, Severity, Status};
use serde_json::{json, Value};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// SARIF level for a check: failures map from severity, warnings never exceed `warning`,
/// checks that could not be completed are notes (they are never read as a pass).
fn level(c: &Check) -> &'static str {
    match (c.status, c.severity) {
        (Status::Fail, Severity::Critical | Severity::High) => "error",
        (Status::Fail, Severity::Medium) | (Status::Warn, Severity::Critical | Severity::High) => {
            "warning"
        }
        _ => "note",
    }
}

/// GitHub's numeric severity (0.0 to 10.0) used to rank alerts.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.5",
    }
}

fn message(c: &Check) -> String {
    let mut text = format!("{}: {}", c.title, c.summary);
    if c.status == Status::Error {
        text.push_str(" (this check could not be completed)");
    }
    for e in &c.evidence {
        text.push_str(&format!("\nEvidence, {}: {}", e.source, e.observed));
    }
    if let Some(fix) = &c.fix {
        text.push_str(&format!("\nFix: {fix}"));
    }
    text
}

/// Build a SARIF log for a report. `artifact` is the file that was checked, or `-` for
/// standard input.
pub fn from_report(report: &Report, artifact: &str, tool_version: &str) -> Value {
    let uri = if artifact == "-" {
        "stdin".to_string()
    } else {
        artifact.replace('\\', "/")
    };

    // One rule per distinct check id, in first-seen order.
    let mut rule_ids: Vec<&str> = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    for c in &report.checks {
        if rule_ids.contains(&c.id.as_str()) {
            continue;
        }
        rule_ids.push(&c.id);
        let mut rule = json!({
            "id": c.id,
            "name": c.title,
            "shortDescription": { "text": c.title },
            "fullDescription": { "text": c.summary },
            "help": { "text": c.fix.clone().unwrap_or_else(|| c.summary.clone()) },
            "defaultConfiguration": { "level": level(&Check { status: Status::Fail, ..c.clone() }) },
            "properties": { "security-severity": security_severity(c.severity) },
        });
        if let Some(r) = &c.reference {
            rule["helpUri"] = json!(r);
        }
        rules.push(rule);
    }

    let results: Vec<Value> = report
        .checks
        .iter()
        .filter(|c| matches!(c.status, Status::Fail | Status::Warn | Status::Error))
        .map(|c| {
            let index = rule_ids.iter().position(|id| *id == c.id).unwrap_or(0);
            json!({
                "ruleId": c.id,
                "ruleIndex": index,
                "level": level(c),
                "message": { "text": message(c) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": 1 },
                    }
                }],
            })
        })
        .collect();

    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "kytheos",
                "version": tool_version,
                "semanticVersion": tool_version,
                "informationUri": "https://kytheos.com",
                "rules": rules,
            }},
            "artifacts": [{ "location": { "uri": uri } }],
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(checks: Vec<Check>) -> Report {
        Report::new("s", "prompt-check", "e/1", checks)
    }

    #[test]
    fn has_the_required_sarif_shape() {
        let r = report(vec![
            Check::new("a.x", "A", Status::Pass, Severity::High, "fine"),
            Check::new("b.y", "B", Status::Fail, Severity::High, "bad")
                .evidence("file", "line 3")
                .fix("do the thing")
                .reference("https://example.com/ref"),
            Check::new("c.z", "C", Status::Warn, Severity::High, "meh"),
        ]);
        let v = from_report(&r, "prompts\\sys.txt", "1.2.3");
        assert_eq!(v["version"], "2.1.0");
        assert!(v["$schema"]
            .as_str()
            .is_some_and(|s| s.contains("sarif-2.1.0")));
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "kytheos");
        assert_eq!(run["tool"]["driver"]["version"], "1.2.3");
        assert_eq!(
            run["tool"]["driver"]["rules"].as_array().map(Vec::len),
            Some(3)
        );
        let results = run["results"].as_array().cloned().unwrap_or_default();
        assert_eq!(results.len(), 2, "the passing check has no result");
        assert_eq!(results[0]["ruleId"], "b.y");
        assert_eq!(results[0]["ruleIndex"], 1);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[1]["level"], "warning",
            "a warning never reaches error"
        );
        let text = results[0]["message"]["text"].as_str().unwrap_or_default();
        assert!(text.contains("line 3") && text.contains("Fix: do the thing"));
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "prompts/sys.txt"
        );
        assert_eq!(
            run["tool"]["driver"]["rules"][1]["helpUri"],
            "https://example.com/ref"
        );
    }

    #[test]
    fn stdin_and_clean_reports() {
        let r = report(vec![Check::new(
            "a",
            "A",
            Status::Pass,
            Severity::Low,
            "ok",
        )]);
        let v = from_report(&r, "-", "0.1.0");
        assert_eq!(v["runs"][0]["results"].as_array().map(Vec::len), Some(0));
        assert_eq!(v["runs"][0]["artifacts"][0]["location"]["uri"], "stdin");
    }

    #[test]
    fn incomplete_checks_are_visible_notes() {
        let r = report(vec![Check::new(
            "a",
            "A",
            Status::Error,
            Severity::High,
            "?",
        )]);
        let v = from_report(&r, "f", "0.1.0");
        assert_eq!(v["runs"][0]["results"][0]["level"], "note");
        assert!(v["runs"][0]["results"][0]["message"]["text"]
            .as_str()
            .is_some_and(|t| t.contains("could not be completed")));
    }
}
