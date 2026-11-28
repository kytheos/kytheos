//! Generate lookalike candidates for a domain: the names criminals register to
//! impersonate a brand. Pure functions, no I/O.
//!
//! Only the brand label is varied (`kytheos` in `mail.kytheos.co.uk` becomes
//! the target, with suffix `co.uk`). Every candidate is a valid ASCII domain;
//! Unicode lookalikes are converted to punycode (`xn--`).

use serde::Serialize;
use std::collections::BTreeSet;

/// How a candidate was made. Ordered by how often each is seen in real
/// phishing and brand abuse, so a limited scan checks the likeliest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Technique {
    /// Same name, different ending: kytheos.co
    TldSwap,
    /// Brand plus a word: kytheos-login.com
    Keyword,
    /// Characters that look alike in ASCII: kythe0s.com, rn for m
    Homoglyph,
    /// A letter missing: kyteos.com
    Omission,
    /// Two neighbouring letters swapped: kyhteos.com
    Transposition,
    /// A letter replaced by a neighbouring key: kytheis.com
    Replacement,
    /// A letter doubled: kytheeos.com
    Repetition,
    /// A hyphen inserted: kyth-eos.com
    Hyphenation,
    /// A vowel swapped for another: kythaos.com
    VowelSwap,
    /// A letter replaced by a look-alike from another script: kytheоs.com (Cyrillic о)
    UnicodeHomoglyph,
}

impl Technique {
    pub fn label(self) -> &'static str {
        match self {
            Technique::TldSwap => "Different ending",
            Technique::Keyword => "Brand plus a word",
            Technique::Homoglyph => "Look-alike characters",
            Technique::Omission => "Missing letter",
            Technique::Transposition => "Swapped letters",
            Technique::Replacement => "Neighbouring key",
            Technique::Repetition => "Doubled letter",
            Technique::Hyphenation => "Added hyphen",
            Technique::VowelSwap => "Changed vowel",
            Technique::UnicodeHomoglyph => "Foreign look-alike letter",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// ASCII (punycode) form, as registered and resolved.
    pub domain: String,
    /// How it is displayed in a browser, when different from `domain`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unicode: Option<String>,
    pub technique: Technique,
}

/// Two-level public suffixes we recognise without a full public suffix list.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in",
    "org.in", "gov.in", "nic.in", "bank.in", "fin.in", "ac.in", "edu.in", "res.in", "firm.in",
    "gen.in", "ind.in", "com.sg", "edu.sg", "gov.sg", "org.sg", "net.sg", "com.ae", "net.ae",
    "gov.ae", "co.ae", "org.ae", "ac.ae", "com.sa", "gov.sa", "co.jp", "com.br", "co.za", "com.my",
    "co.nz", "com.tr", // More countries: government, company and network endings.
    "gov.au", "edu.au", "govt.nz", "org.nz", "gov.br", "net.br", "org.br", "com.mx", "gob.mx",
    "com.ar", "gob.ar", "com.co", "gov.co", "com.pe", "gob.pe", "gob.cl", "gouv.fr", "gob.es",
    "gov.pt", "gov.it", "gov.pl", "com.pl", "gv.at", "co.at", "gov.ie", "co.il", "gov.il",
    "gov.tr", "com.eg", "gov.eg", "com.qa", "gov.qa", "com.kw", "com.om", "com.bh", "gov.za",
    "com.ng", "gov.ng", "co.ke", "go.ke", "com.gh", "com.pk", "gov.pk", "com.bd", "gov.bd",
    "gov.lk", "com.np", "gov.my", "co.id", "go.id", "com.ph", "gov.ph", "co.th", "go.th", "com.vn",
    "gov.vn", "com.cn", "gov.cn", "com.hk", "gov.hk", "com.tw", "gov.tw", "ne.jp", "or.jp",
    "go.jp", "ac.jp", "co.kr", "go.kr", "or.kr", "com.ua", "com.ru",
];

/// Endings commonly used for impersonation, plus the regional ones we serve.
const TLDS: &[&str] = &[
    "com", "net", "org", "co", "io", "ai", "app", "info", "biz", "xyz", "online", "site", "store",
    "tech", "live", "me", "cc", "us", "in", "ae", "sg", "uk", "co.uk", "co.in", "com.sg",
    // Country endings across the world, most used first.
    "de", "fr", "es", "it", "nl", "eu", "ca", "au", "com.au", "br", "com.br", "mx", "com.mx", "jp",
    "co.jp", "cn", "com.cn", "ru", "kr", "id", "co.id", "ph", "my", "com.my", "pk", "ng", "za",
    "co.za", "sa", "com.sa", "tr", "com.tr", "pl", "ch", "top", "shop", "vip", "icu",
];

const KEYWORDS: &[&str] = &[
    "login", "secure", "support", "account", "verify", "portal", "app", "mail", "online", "help",
    "pay", "id",
];

const VOWELS: &[char] = &['a', 'e', 'i', 'o', 'u'];

/// ASCII character groups that read alike.
const ASCII_HOMOGLYPHS: &[(&str, &str)] = &[
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("1", "l"),
    ("i", "1"),
    ("i", "l"),
    ("l", "i"),
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("vv", "w"),
    ("d", "cl"),
    ("cl", "d"),
    ("g", "q"),
    ("q", "g"),
    ("u", "v"),
    ("v", "u"),
    ("e", "3"),
    ("s", "5"),
    ("b", "6"),
];

/// Accented letters and the plain letter they are mistaken for.
const ACCENTS: &[(char, char)] = &[
    ('á', 'a'),
    ('à', 'a'),
    ('â', 'a'),
    ('ä', 'a'),
    ('ã', 'a'),
    ('å', 'a'),
    ('é', 'e'),
    ('è', 'e'),
    ('ê', 'e'),
    ('ë', 'e'),
    ('í', 'i'),
    ('ì', 'i'),
    ('î', 'i'),
    ('ï', 'i'),
    ('ı', 'i'),
    ('ó', 'o'),
    ('ò', 'o'),
    ('ô', 'o'),
    ('ö', 'o'),
    ('õ', 'o'),
    ('ø', 'o'),
    ('ú', 'u'),
    ('ù', 'u'),
    ('û', 'u'),
    ('ü', 'u'),
    ('ç', 'c'),
    ('ñ', 'n'),
    ('ß', 's'),
    ('ş', 's'),
    ('ğ', 'g'),
];

/// Latin letters and their Cyrillic look-alikes.
const UNICODE_HOMOGLYPHS: &[(char, char)] = &[
    ('a', 'а'),
    ('c', 'с'),
    ('e', 'е'),
    ('i', 'і'),
    ('j', 'ј'),
    ('o', 'о'),
    ('p', 'р'),
    ('s', 'ѕ'),
    ('x', 'х'),
    ('y', 'у'),
    ('o', 'ο'), // Greek omicron
];

/// Whole name look-alikes: most registries refuse a name that mixes Latin with
/// Cyrillic or Greek, so the registrable disguise is the whole name written in
/// one other alphabet (`аррӏе` for `apple`). Only letters that read the same
/// are listed; a name is converted only when every letter has a twin.
const WHOLE_SCRIPT: &[(&str, &[(char, char)])] = &[
    (
        "Cyrillic",
        &[
            ('a', 'а'),
            ('c', 'с'),
            ('d', 'ԁ'),
            ('e', 'е'),
            ('h', 'һ'),
            ('i', 'і'),
            ('j', 'ј'),
            ('k', 'к'),
            ('l', 'ӏ'),
            ('o', 'о'),
            ('p', 'р'),
            ('q', 'ԛ'),
            ('s', 'ѕ'),
            ('w', 'ԝ'),
            ('x', 'х'),
            ('y', 'у'),
        ],
    ),
    (
        "Greek",
        &[
            ('a', 'α'),
            ('i', 'ι'),
            ('k', 'κ'),
            ('o', 'ο'),
            ('p', 'ρ'),
            ('u', 'υ'),
            ('v', 'ν'),
            ('x', 'χ'),
        ],
    ),
];

/// The whole label rewritten in one look-alike alphabet, when every letter has a twin.
fn whole_script(chars: &[char], table: &[(char, char)]) -> Option<Vec<char>> {
    let mut letters = 0;
    let out: Option<Vec<char>> = chars
        .iter()
        .map(|c| {
            if c.is_ascii_digit() || *c == '-' {
                Some(*c)
            } else {
                letters += 1;
                table.iter().find(|(l, _)| l == c).map(|(_, o)| *o)
            }
        })
        .collect();
    out.filter(|_| letters >= 2)
}

fn qwerty_neighbours(c: char) -> &'static str {
    match c {
        'q' => "wa",
        'w' => "qeas",
        'e' => "wrsd",
        'r' => "etdf",
        't' => "ryfg",
        'y' => "tugh",
        'u' => "yihj",
        'i' => "uojk",
        'o' => "ipkl",
        'p' => "ol",
        'a' => "qwsz",
        's' => "awedxz",
        'd' => "serfcx",
        'f' => "drtgvc",
        'g' => "ftyhbv",
        'h' => "gyujnb",
        'j' => "huikmn",
        'k' => "jiolm",
        'l' => "kop",
        'z' => "asx",
        'x' => "zsdc",
        'c' => "xdfv",
        'v' => "cfgb",
        'b' => "vghn",
        'n' => "bhjm",
        'm' => "njk",
        _ => "",
    }
}

/// Split a normalised domain into (brand label, public suffix).
/// `mail.kytheos.co.uk` gives `("kytheos", "co.uk")`.
pub fn split(domain: &str) -> Option<(String, String)> {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let last_two = labels[labels.len() - 2..].join(".");
    let suffix_len = if labels.len() >= 3 && TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) {
        2
    } else {
        1
    };
    let brand = labels[labels.len() - suffix_len - 1];
    let suffix = labels[labels.len() - suffix_len..].join(".");
    Some((brand.to_string(), suffix))
}

/// A label we can register: LDH, 1 to 63 characters, no edge hyphens, no `--` at positions 3 and 4
/// unless it is punycode.
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && (label.get(2..4) != Some("--") || label.starts_with("xn--"))
}

struct Collector {
    original: String,
    seen: BTreeSet<String>,
    out: Vec<Candidate>,
}

impl Collector {
    /// Add `label.suffix`. `label` may be Unicode: it is IDNA encoded, and the
    /// readable form is kept for display.
    fn push(&mut self, label: &str, suffix: &str, technique: Technique) {
        let display = format!("{label}.{suffix}");
        let (domain, unicode) = if label.is_ascii() {
            if !valid_label(label) {
                return;
            }
            (display, None)
        } else {
            let Ok(ascii) = idna::domain_to_ascii(&display) else {
                return;
            };
            if !ascii.split('.').all(valid_label) {
                return;
            }
            (ascii, Some(display))
        };
        if domain != self.original && self.seen.insert(domain.clone()) {
            self.out.push(Candidate {
                domain,
                unicode,
                technique,
            });
        }
    }
}

/// The readable form of a brand label: `xn--bcher-kva` becomes `bücher`.
fn readable(label: &str) -> String {
    if label.starts_with("xn--") {
        let (unicode, result) = idna::domain_to_unicode(label);
        if result.is_ok() {
            return unicode;
        }
    }
    label.to_string()
}

/// All candidates for `domain`, likeliest techniques first, without duplicates
/// and without the domain itself. `domain` must be normalised ASCII.
pub fn candidates(domain: &str) -> Vec<Candidate> {
    let Some((ascii_brand, suffix)) = split(domain) else {
        return Vec::new();
    };
    // Mutate what people see (bücher), not its encoding (xn--bcher-kva).
    let brand = readable(&ascii_brand);
    let mut c = Collector {
        original: format!("{ascii_brand}.{suffix}"),
        seen: BTreeSet::new(),
        out: Vec::new(),
    };
    let chars: Vec<char> = brand.chars().collect();
    let n = chars.len();
    let join = |v: &[char]| v.iter().collect::<String>();

    for tld in TLDS {
        c.push(&brand, tld, Technique::TldSwap);
    }
    for kw in KEYWORDS {
        c.push(&format!("{brand}-{kw}"), &suffix, Technique::Keyword);
        c.push(&format!("{kw}-{brand}"), &suffix, Technique::Keyword);
        c.push(&format!("{brand}{kw}"), &suffix, Technique::Keyword);
    }
    c.push(&format!("my{brand}"), &suffix, Technique::Keyword);
    for (from, to) in ASCII_HOMOGLYPHS {
        let mut start = 0;
        while let Some(pos) = brand[start..].find(from) {
            let at = start + pos;
            let label = format!("{}{}{}", &brand[..at], to, &brand[at + from.len()..]);
            c.push(&label, &suffix, Technique::Homoglyph);
            start = at + from.len();
        }
    }
    // Accents dropped one at a time, then all at once: bücher gives bucher.
    let mut plain = chars.clone();
    for i in 0..n {
        if let Some((_, base)) = ACCENTS.iter().find(|(a, _)| *a == chars[i]) {
            let mut v = chars.clone();
            v[i] = *base;
            c.push(&join(&v), &suffix, Technique::Homoglyph);
            plain[i] = *base;
        }
    }
    c.push(&join(&plain), &suffix, Technique::Homoglyph);
    for i in 0..n {
        let mut v = chars.clone();
        v.remove(i);
        c.push(&join(&v), &suffix, Technique::Omission);
    }
    for i in 0..n.saturating_sub(1) {
        let mut v = chars.clone();
        v.swap(i, i + 1);
        c.push(&join(&v), &suffix, Technique::Transposition);
    }
    for i in 0..n {
        for k in qwerty_neighbours(chars[i]).chars() {
            let mut v = chars.clone();
            v[i] = k;
            c.push(&join(&v), &suffix, Technique::Replacement);
        }
    }
    for i in 0..n {
        let mut v = chars.clone();
        v.insert(i, chars[i]);
        c.push(&join(&v), &suffix, Technique::Repetition);
    }
    for i in 1..n {
        let mut v = chars.clone();
        v.insert(i, '-');
        c.push(&join(&v), &suffix, Technique::Hyphenation);
    }
    for i in 0..n {
        if VOWELS.contains(&chars[i]) {
            for vowel in VOWELS {
                if *vowel != chars[i] {
                    let mut v = chars.clone();
                    v[i] = *vowel;
                    c.push(&join(&v), &suffix, Technique::VowelSwap);
                }
            }
        }
    }
    for (_, table) in WHOLE_SCRIPT {
        if let Some(v) = whole_script(&chars, table) {
            c.push(&join(&v), &suffix, Technique::UnicodeHomoglyph);
        }
    }
    for i in 0..n {
        for (latin, other) in UNICODE_HOMOGLYPHS {
            if chars[i] == *latin {
                let mut v = chars.clone();
                v[i] = *other;
                c.push(&join(&v), &suffix, Technique::UnicodeHomoglyph);
            }
        }
    }
    // Stable sort keeps generation order within a technique.
    c.out.sort_by_key(|x| x.technique);
    c.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domains(v: &[Candidate]) -> Vec<&str> {
        v.iter().map(|c| c.domain.as_str()).collect()
    }

    #[test]
    fn splits_brand_and_suffix() {
        assert_eq!(split("kytheos.com"), Some(("kytheos".into(), "com".into())));
        assert_eq!(
            split("mail.kytheos.co.uk"),
            Some(("kytheos".into(), "co.uk".into()))
        );
        assert_eq!(
            split("www.softtask.co"),
            Some(("softtask".into(), "co".into()))
        );
        assert_eq!(split("com"), None);
    }

    #[test]
    fn generates_each_technique() {
        let c = candidates("kytheos.com");
        let d = domains(&c);
        for expected in [
            "kytheos.co",
            "kytheos.net",
            "kytheos-login.com",
            "kythe0s.com",
            "kyteos.com",
            "kyhteos.com",
            "kytheis.com",
            "kytheeos.com",
            "kyth-eos.com",
            "kythaos.com",
        ] {
            assert!(d.contains(&expected), "missing {expected}");
        }
        let cyr = c
            .iter()
            .find(|x| x.unicode.as_deref() == Some("kytheоs.com"))
            .unwrap_or_else(|| panic!("no Cyrillic о candidate"));
        assert!(cyr.domain.starts_with("xn--"));
        assert_eq!(cyr.technique, Technique::UnicodeHomoglyph);
    }

    #[test]
    fn whole_name_in_another_alphabet() {
        let c = candidates("apple.com");
        assert!(
            c.iter().any(|x| x.unicode.as_deref() == Some("аррӏе.com")),
            "no all Cyrillic candidate"
        );
        let c = candidates("akio.com");
        assert!(
            c.iter().any(|x| x.unicode.as_deref() == Some("ακιο.com")),
            "no all Greek candidate"
        );
        // "kytheos" has a t, which has no Cyrillic or Greek twin: no all foreign candidate.
        let all_foreign = |u: &str| {
            u.split('.')
                .next()
                .is_some_and(|l| l.chars().all(|ch| !ch.is_ascii_alphabetic()))
        };
        assert!(!candidates("kytheos.com")
            .iter()
            .any(|x| x.unicode.as_deref().is_some_and(all_foreign)));
    }

    #[test]
    fn never_includes_the_original_or_duplicates() {
        let c = candidates("kytheos.com");
        let d = domains(&c);
        assert!(!d.contains(&"kytheos.com"));
        let unique: BTreeSet<&str> = d.iter().copied().collect();
        assert_eq!(unique.len(), d.len());
    }

    #[test]
    fn all_candidates_are_valid_names() {
        for c in candidates("softtask.co.in") {
            for label in c.domain.split('.') {
                assert!(valid_label(label), "{}", c.domain);
            }
            assert!(c.domain.len() <= 253);
        }
    }

    #[test]
    fn likeliest_techniques_come_first() {
        let c = candidates("kytheos.com");
        assert_eq!(c[0].technique, Technique::TldSwap);
        assert!(c.windows(2).all(|w| w[0].technique <= w[1].technique));
    }

    #[test]
    fn mutates_the_readable_form_of_idn_brands() {
        let c = candidates("xn--bcher-kva.de");
        assert!(c.iter().all(|x| !x.domain.contains("kva-")));
        let login = c
            .iter()
            .find(|x| x.unicode.as_deref() == Some("bücher-login.de"))
            .unwrap_or_else(|| panic!("no bücher-login.de"));
        assert!(login.domain.starts_with("xn--"));
        assert!(c
            .iter()
            .any(|x| x.unicode.as_deref() == Some("bucher.de") || x.domain == "bucher.de"));
        for x in &c {
            assert!(x.domain.split('.').all(valid_label), "{}", x.domain);
        }
    }

    #[test]
    fn rn_and_m_homoglyphs() {
        let d = candidates("modern.com");
        let d = domains(&d);
        assert!(d.contains(&"rnodern.com"));
        assert!(d.contains(&"modem.com"));
    }
}
