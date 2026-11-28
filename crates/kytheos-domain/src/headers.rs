//! Content Security Policy analysis for the web checks. Pure functions, no I/O.

/// The source list of `directive` in a CSP header, lower cased.
/// `None` when the directive is absent; an empty list means no sources ('none').
pub fn directive(csp: &str, name: &str) -> Option<Vec<String>> {
    csp.split(';').find_map(|part| {
        let mut words = part.split_whitespace();
        let key = words.next()?;
        key.eq_ignore_ascii_case(name)
            .then(|| words.map(|w| w.to_ascii_lowercase()).collect())
    })
}

/// A source that allows any host: `*` or a bare scheme such as `https:`.
fn is_broad(source: &str) -> bool {
    source == "*" || (source.ends_with(':') && !source.starts_with('\''))
}

/// Whether `frame-ancestors` actually stops other sites framing the page.
pub fn frame_ancestors_restrictive(sources: &[String]) -> bool {
    !sources.iter().any(|s| is_broad(s))
}

/// Why a CSP does not meaningfully limit scripts. Empty when it does.
pub fn script_weaknesses(csp: &str) -> Vec<&'static str> {
    let Some(sources) = directive(csp, "script-src").or_else(|| directive(csp, "default-src"))
    else {
        return vec!["it has no script-src or default-src, so scripts may load from anywhere"];
    };
    let nonce_or_hash = sources.iter().any(|s| {
        s.starts_with("'nonce-")
            || s.starts_with("'sha256-")
            || s.starts_with("'sha384-")
            || s.starts_with("'sha512-")
    });
    let strict_dynamic = nonce_or_hash && sources.iter().any(|s| s == "'strict-dynamic'");
    let mut out = Vec::new();
    // With a nonce or hash, browsers ignore 'unsafe-inline'; with 'strict-dynamic', host sources too.
    if !nonce_or_hash && sources.iter().any(|s| s == "'unsafe-inline'") {
        out.push("it allows inline scripts ('unsafe-inline')");
    }
    if !strict_dynamic && sources.iter().any(|s| is_broad(s)) {
        out.push("it allows scripts from any host (* or a bare scheme)");
    }
    if sources.iter().any(|s| s == "'unsafe-eval'") {
        out.push("it allows eval ('unsafe-eval')");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_directives() {
        let csp = "default-src 'self'; Frame-Ancestors 'none'";
        assert_eq!(
            directive(csp, "frame-ancestors"),
            Some(vec!["'none'".into()])
        );
        assert_eq!(directive(csp, "script-src"), None);
        assert_eq!(
            directive("frame-ancestors", "frame-ancestors"),
            Some(vec![])
        );
    }

    #[test]
    fn frame_ancestors() {
        let f = |c: &str| {
            frame_ancestors_restrictive(&directive(c, "frame-ancestors").unwrap_or_default())
        };
        assert!(f("frame-ancestors 'none'"));
        assert!(f("frame-ancestors 'self' https://partner.example"));
        assert!(!f("frame-ancestors *"));
        assert!(!f("frame-ancestors 'self' https:"));
    }

    #[test]
    fn script_policies() {
        assert!(script_weaknesses("default-src 'self'").is_empty());
        assert!(script_weaknesses(
            "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'"
        )
        .is_empty());
        assert_eq!(script_weaknesses("").len(), 1);
        assert_eq!(script_weaknesses("frame-ancestors 'none'").len(), 1);
        assert_eq!(script_weaknesses("script-src * 'unsafe-eval'").len(), 2);
        assert_eq!(
            script_weaknesses("default-src 'self' 'unsafe-inline'").len(),
            1
        );
    }
}
