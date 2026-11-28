//! Reduce a domain label to how it reads, so look-alikes compare equal, and
//! tell which writing systems a label uses.
//!
//! Built on Unicode Technical Standard 39 (security mechanisms): the
//! confusables skeleton maps characters from every script that look alike to
//! one prototype, so `pаypal` (Cyrillic а), `ρaypal` (Greek rho), `ｐａｙｐａｌ`
//! (fullwidth) and `paypa1` all reduce to the same skeleton as `paypal`. The
//! restriction levels say whether mixing scripts in one label is normal (Latin
//! with Japanese, Chinese or Korean) or a known disguise (Latin with Cyrillic
//! or Greek).

use unicode_normalization::char::is_combining_mark;
use unicode_script::{Script, UnicodeScript};
use unicode_security::{RestrictionLevel, RestrictionLevelDetection};

/// How a label reads: Unicode confusables skeleton (UTS 39), accents removed,
/// lower case, ASCII digit swaps undone, multi letter tricks folded (`rn` to
/// `m`, `vv` to `w`, `cl` to `d`), hyphens removed, and `i`, `l`, `1` treated
/// as one letter.
pub fn skeleton(label: &str) -> String {
    let lower = label.to_lowercase();
    let mut s = String::with_capacity(lower.len());
    for c in unicode_security::skeleton(&lower) {
        if is_combining_mark(c) {
            continue;
        }
        for c in c.to_lowercase() {
            let mapped = match c {
                '0' => 'o',
                '1' | 'i' | '|' => 'l',
                '3' => 'e',
                '5' | '$' => 's',
                '@' => 'a',
                other => other,
            };
            if mapped != '-' && mapped != '_' {
                s.push(mapped);
            }
        }
    }
    s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
}

/// True when a label is written in another script but reads entirely as Latin
/// letters (a whole script confusable, such as `аррӏе` in Cyrillic).
pub fn reads_as_latin(label: &str) -> bool {
    let has_other = scripts(label).iter().any(|s| *s != "Latin");
    has_other
        && unicode_security::skeleton(&label.to_lowercase())
            .filter(|c| !is_combining_mark(*c))
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// The writing systems a label uses, in order of first appearance, by their
/// Unicode names (`Latin`, `Cyrillic`, `Arabic`, `Devanagari`, `Han` ...).
/// Digits, hyphens and marks shared by every script are not counted.
pub fn scripts(label: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for c in label.chars() {
        let s = c.script();
        if matches!(s, Script::Common | Script::Inherited | Script::Unknown) {
            continue;
        }
        let name = s.full_name();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// How a label mixes writing systems (UTS 39 restriction levels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mixing {
    /// One writing system, or plain ASCII.
    None,
    /// Latin with Chinese, Japanese or Korean: normal in those languages.
    Normal,
    /// Latin with one other writing system that is rarely confused with it
    /// (for example Devanagari or Arabic). Unusual, worth a warning.
    Unusual,
    /// Latin with Cyrillic, Greek or several scripts: the classic disguise.
    Deceptive,
}

pub fn mixing(label: &str) -> Mixing {
    let core: String = label.chars().filter(|c| *c != '-').collect();
    match core.as_str().detect_restriction_level() {
        RestrictionLevel::ASCIIOnly | RestrictionLevel::SingleScript => Mixing::None,
        RestrictionLevel::HighlyRestrictive => Mixing::Normal,
        RestrictionLevel::ModeratelyRestrictive => Mixing::Unusual,
        RestrictionLevel::MinimallyRestrictive | RestrictionLevel::Unrestricted => {
            Mixing::Deceptive
        }
    }
}

/// Optimal string alignment distance (Damerau-Levenshtein with adjacent swaps),
/// stopping early once it exceeds `max`.
pub fn distance_within(a: &str, b: &str, max: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let (n, m) = (a.len(), b.len());
    let mut prev2 = vec![0usize; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(prev2[j - 2] + 1);
            }
            cur[j] = v;
            row_min = row_min.min(v);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[m];
    (d <= max).then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn look_alikes_share_a_skeleton() {
        let want = skeleton("paypal");
        for s in [
            "pаypal",       // Cyrillic а
            "ρaypal",       // Greek rho
            "ｐａｙｐａｌ", // fullwidth
            "paypa1",
            "pàypal",
            "PAYPAL",
            "pay-pal",
            "paypaI",
        ] {
            assert_eq!(skeleton(s), want, "{s}");
        }
        assert_eq!(skeleton("rnicrosoft"), skeleton("microsoft"));
        assert_eq!(skeleton("vvhatsapp"), skeleton("whatsapp"));
        assert_eq!(skeleton("gооglе"), skeleton("google")); // Cyrillic о and е
        assert_eq!(skeleton("аmаzоn"), skeleton("amazon"));
        assert_ne!(skeleton("paypal"), skeleton("paydal"));
    }

    #[test]
    fn scripts_and_whole_script_look_alikes() {
        assert!(reads_as_latin("аррӏе")); // all Cyrillic
        assert!(!reads_as_latin("apple"));
        assert!(!reads_as_latin("भारत"));
        assert!(!reads_as_latin("مثال"));
        assert!(!reads_as_latin("例え"));
        assert_eq!(scripts("pаypal"), vec!["Latin", "Cyrillic"]);
        assert_eq!(scripts("bücher-2"), vec!["Latin"]);
        assert_eq!(scripts("भारत"), vec!["Devanagari"]);
        assert_eq!(scripts("東京"), vec!["Han"]);
    }

    #[test]
    fn mixing_levels() {
        assert_eq!(mixing("example"), Mixing::None);
        assert_eq!(mixing("bücher"), Mixing::None);
        assert_eq!(mixing("пример"), Mixing::None);
        assert_eq!(mixing("sony-ソニー"), Mixing::Normal);
        assert_eq!(mixing("pаypal"), Mixing::Deceptive);
        assert_eq!(mixing("ρaypal"), Mixing::Deceptive);
    }

    #[test]
    fn distances() {
        assert_eq!(distance_within("hdfcbank", "hdfcbank", 1), Some(0));
        assert_eq!(distance_within("hdfcbannk", "hdfcbank", 1), Some(1));
        assert_eq!(distance_within("hdfcbnak", "hdfcbank", 1), Some(1)); // swap
        assert_eq!(distance_within("hdfcbnk", "hdfcbank", 1), Some(1));
        assert_eq!(distance_within("hdfc", "hdfcbank", 1), None);
        assert_eq!(distance_within("flipkrat", "flipkart", 1), Some(1));
        assert_eq!(distance_within("amazon", "google", 1), None);
    }
}
