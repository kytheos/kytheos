//! `kytheos credits`, and the cost confirmation every paid command goes through.
//!
//! `kytheos credits` asks the Kytheos API (`GET /v1/credits`, signed in with `kytheos login` or
//! `KYTHEOS_TOKEN`) for the organisation's balance, plan, monthly free credits and recent use.
//!
//! Paid commands (secrets, dependency and config checks for signed in organisations, platform
//! plan M4) print what a run costs before it starts and ask first when it costs
//! `CONFIRM_ABOVE` credits or more. `--yes` answers for scripts and CI; without a terminal and
//! without `--yes`, a large run does not start (`scan.rs`).

use std::io::{BufRead, Write};
use std::process::ExitCode;

use serde_json::Value;

use crate::auth::{self, Bearer, Fail};
use crate::output::{self, print_json};

/// Runs that cost this many credits or more ask first. Matches CREDIT_POLICY.confirmAbove in
/// apps/console/src/lib/credits.ts (a proposal for the founder).
pub const CONFIRM_ABOVE: i64 = 10;

/// Print the cost of a run and, at or above `threshold`, ask before it starts.
pub fn confirm_cost(
    what: &str,
    cost: i64,
    threshold: i64,
    yes: bool,
    interactive: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let unit = if cost == 1 { "credit" } else { "credits" };
    let _ = writeln!(out, "This {what} uses {cost} {unit}.");
    if cost < threshold || yes {
        return Ok(());
    }
    if !interactive {
        return Err(Fail::new(
            output::EXIT_BAD_INPUT,
            format!("Runs of {threshold} credits or more ask first. Add --yes to start it from a script or CI."),
        ));
    }
    let _ = write!(out, "Start it? [y/N] ");
    let _ = out.flush();
    let mut answer = String::new();
    let _ = input.read_line(&mut answer);
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(Fail::new(
            output::EXIT_BAD_INPUT,
            "Not started. No credits were used.",
        ))
    }
}

/// `kytheos credits`.
pub async fn show(json: bool) -> ExitCode {
    match show_inner(json).await {
        Ok(code) => code,
        Err(f) => f.exit(),
    }
}

async fn show_inner(json: bool) -> Result<ExitCode, Fail> {
    let Some(source) = auth::signed_in()? else {
        return Err(Fail::new(
            output::EXIT_FINDINGS,
            "You are not signed in. Run kytheos login, or set KYTHEOS_TOKEN in CI.",
        ));
    };
    let api = auth::api_url()?;
    let http = auth::client()?;
    let mut bearer = Bearer::new(source);
    let info = auth::api_get(&http, &mut bearer, &format!("{api}/v1/credits")).await?;
    if json {
        if let Err(code) = print_json(&info) {
            return Ok(code);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let console = auth::console_url().unwrap_or_default();
    print!("{}", render(&info, &console));
    Ok(ExitCode::SUCCESS)
}

fn int(v: &Value, path: &[&str]) -> Option<i64> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_i64()
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

/// Thousands separators: 12,480.
fn n(v: i64) -> String {
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if v < 0 {
        format!("-{out}")
    } else {
        out
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// "30 Sep 2026" for Unix milliseconds, UTC (style guide section 15).
pub fn date(ms: i64) -> String {
    // Days to civil date (Howard Hinnant's algorithm).
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or(0))
        .unwrap_or(&"Jan");
    format!("{day} {name} {year}")
}

fn plural(v: i64) -> &'static str {
    if v == 1 {
        "credit"
    } else {
        "credits"
    }
}

/// The text `kytheos credits` prints.
pub fn render(info: &Value, console: &str) -> String {
    let mut s = String::new();
    let plan = text(info, &["plan_name"]).unwrap_or("Free");
    let spendable = int(info, &["spendable"]).unwrap_or(0).max(0);
    s.push_str(&format!(
        "Available now: {} {}\n",
        n(spendable),
        plural(spendable)
    ));
    let reserved = int(info, &["reserved"]).unwrap_or(0);
    if reserved > 0 {
        s.push_str(&format!(
            "Held for runs in progress: {} {}\n",
            n(reserved),
            plural(reserved)
        ));
    }
    let monthly = int(info, &["monthly_credits"]).unwrap_or(0);
    if monthly > 0 {
        let next = int(info, &["monthly_grant", "next_at"])
            .map(|at| format!(", next on {}", date(at)))
            .unwrap_or_default();
        s.push_str(&format!(
            "Plan: {plan}, {} free credits a month{next}\n",
            n(monthly)
        ));
    } else {
        s.push_str(&format!("Plan: {plan}, credits set by your agreement\n"));
    }
    if let (Some(at), Some(amount)) = (
        int(info, &["next_expiry", "at"]),
        int(info, &["next_expiry", "amount"]),
    ) {
        s.push_str(&format!(
            "Next expiry: {} {}, use by {}\n",
            n(amount),
            plural(amount),
            date(at - 1)
        ));
    }
    let recent: Vec<&Value> = info
        .get("recent")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    if !recent.is_empty() {
        s.push_str("\nRecent use\n");
        for e in recent {
            let amount = int(e, &["amount"]).unwrap_or(0);
            let what = text(e, &["product"])
                .or_else(|| text(e, &["kind"]))
                .unwrap_or("entry");
            let when = int(e, &["at"]).map(date).unwrap_or_default();
            let sign = if amount > 0 { "+" } else { "" };
            s.push_str(&format!("  {when:<12} {what:<20} {sign}{}\n", n(amount)));
        }
    }
    s.push_str(&format!(
        "\nPaid runs show their cost first; runs of {CONFIRM_ABOVE} credits or more ask before they start (--yes skips the question).\n"
    ));
    if let Some(org) = text(info, &["org_id"]) {
        if !console.is_empty() {
            s.push_str(&format!(
                "\nHistory and top up: {console}/o/{org}/credits\n"
            ));
        }
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use serde_json::json;

    fn ask(cost: i64, yes: bool, interactive: bool, typed: &str) -> (Result<(), Fail>, String) {
        let mut input = typed.as_bytes();
        let mut out = Vec::new();
        let r = confirm_cost(
            "secrets check",
            cost,
            CONFIRM_ABOVE,
            yes,
            interactive,
            &mut input,
            &mut out,
        );
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn small_runs_print_the_cost_and_go_ahead() {
        let (r, out) = ask(1, false, false, "");
        assert!(r.is_ok());
        assert_eq!(out, "This secrets check uses 1 credit.\n");
    }

    #[test]
    fn large_runs_ask_first() {
        let (r, out) = ask(25, false, true, "y\n");
        assert!(r.is_ok());
        assert_eq!(out, "This secrets check uses 25 credits.\nStart it? [y/N] ");
        let (r, _) = ask(25, false, true, "yes\n");
        assert!(r.is_ok());
        for no in ["\n", "n\n", "no\n", ""] {
            let err = ask(25, false, true, no).0.expect_err("declined");
            assert_eq!(err.code, output::EXIT_BAD_INPUT);
            assert_eq!(err.message, "Not started. No credits were used.");
        }
    }

    #[test]
    fn yes_skips_the_question_and_scripts_need_it() {
        let (r, out) = ask(CONFIRM_ABOVE, true, false, "");
        assert!(r.is_ok());
        assert!(!out.contains("[y/N]"));
        let err = ask(CONFIRM_ABOVE, false, false, "y\n")
            .0
            .expect_err("needs --yes");
        assert!(err.message.contains("--yes"));
    }

    #[test]
    fn formats_numbers_and_dates() {
        assert_eq!(n(12_480), "12,480");
        assert_eq!(n(100), "100");
        assert_eq!(n(-1_000), "-1,000");
        assert_eq!(date(0), "1 Jan 1970");
        assert_eq!(date(1_798_761_600_000), "1 Jan 2027");
        assert_eq!(date(1_798_761_600_000 - 1), "31 Dec 2026");
        assert_eq!(date(1_772_323_200_000), "1 Mar 2026");
    }

    #[test]
    fn renders_balance_plan_expiry_and_recent_use() {
        let info = json!({
            "org_id": "org_acme0123456789",
            "plan": "free",
            "plan_name": "Free",
            "monthly_credits": 100,
            "balance": 96,
            "spendable": 95,
            "reserved": 1,
            "remaining": 95,
            "next_expiry": {"at": 1_798_761_600_000_i64, "amount": 95},
            "monthly_grant": {"month": "2026-11", "granted": true, "amount": 100, "next_at": 1_796_083_200_000_i64},
            "recent": [
                {"kind": "debit", "product": "secrets-check", "amount": -1, "at": 1_795_867_200_000_i64},
                {"kind": "grant", "product": null, "amount": 100, "at": 1_795_867_200_000_i64}
            ]
        });
        let text = render(&info, "https://app.kytheos.com");
        assert_eq!(
            text,
            "Available now: 95 credits\n\
             Held for runs in progress: 1 credit\n\
             Plan: Free, 100 free credits a month, next on 1 Dec 2026\n\
             Next expiry: 95 credits, use by 31 Dec 2026\n\
             \n\
             Recent use\n  \
             28 Nov 2026  secrets-check        -1\n  \
             28 Nov 2026  grant                +100\n\
             \n\
             Paid runs show their cost first; runs of 10 credits or more ask before they start (--yes skips the question).\n\
             \n\
             History and top up: https://app.kytheos.com/o/org_acme0123456789/credits\n"
        );
    }
}
