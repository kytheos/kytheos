//! Well known MCP server packages, for spotting lookalikes. A list that can grow: add a
//! package here once it is confirmed on its registry page. Exact matches are fine; names one
//! or two edits away (or differing only by lookalike characters) are flagged.

/// npm packages.
pub const NPM: &[&str] = &[
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-redis",
    "@modelcontextprotocol/server-gdrive",
    "@modelcontextprotocol/inspector",
    "@playwright/mcp",
    "@upstash/context7-mcp",
    "@notionhq/notion-mcp-server",
];

/// PyPI packages, run with uvx or pipx.
pub const PYPI: &[&str] = &[
    "mcp-server-fetch",
    "mcp-server-git",
    "mcp-server-time",
    "mcp-server-sqlite",
];

/// Damerau-Levenshtein distance (adjacent swaps count as one edit), on characters.
pub fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[n][m]
}

/// Map lookalike characters to the letters they imitate, for comparison only.
fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'I' | 'l' | '|' => 'l',
            'а' => 'a',
            'е' => 'e',
            'о' => 'o',
            'р' => 'p',
            'с' => 'c',
            'х' => 'x',
            'у' => 'y',
            'ѕ' => 's',
            'і' => 'i',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

/// The known package a name imitates, if it is close to one but not the same.
pub fn imitates(name: &str, known: &[&'static str]) -> Option<&'static str> {
    if known.contains(&name) {
        return None;
    }
    let folded = fold(name);
    let mut best: Option<(&'static str, usize)> = None;
    for k in known {
        let d = if fold(k) == folded {
            1
        } else {
            distance(&folded, &fold(k))
        };
        let limit = if k.chars().count() > 12 { 2 } else { 1 };
        if d <= limit && best.is_none_or(|(_, bd)| d < bd) {
            best = Some((k, d));
        }
    }
    best.map(|(k, _)| k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_counts_swaps_as_one() {
        assert_eq!(distance("filesystem", "filesytsem"), 1);
        assert_eq!(distance("abc", "abc"), 0);
        assert_eq!(distance("abc", "abd"), 1);
    }

    #[test]
    fn spots_imitations_but_not_the_real_name() {
        assert_eq!(
            imitates("@modelcontextprotocol/server-filesystem", NPM),
            None
        );
        assert_eq!(
            imitates("@modelcontextprotocol/server-filesytem", NPM),
            Some("@modelcontextprotocol/server-filesystem")
        );
        assert_eq!(
            imitates("@modelcontextprotocoI/server-memory", NPM),
            Some("@modelcontextprotocol/server-memory")
        );
        assert_eq!(imitates("@playwrigth/mcp", NPM), Some("@playwright/mcp"));
        assert_eq!(imitates("mcp-server-fecth", PYPI), Some("mcp-server-fetch"));
        assert_eq!(imitates("left-pad", NPM), None);
    }
}
