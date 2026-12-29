use std::collections::HashSet;
use std::path::Path;

use crate::error::VersoError;

/// Parsed result of loading a batch descriptor/xpub file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchInput {
    /// Deduplicated descriptors/keys in first-seen order.
    pub entries: Vec<String>,
    /// Total lines read from the file.
    pub total_lines: usize,
    /// Blank/whitespace-only lines skipped.
    pub blank_lines_skipped: usize,
    /// Full-line `#` comments skipped.
    pub comment_lines_skipped: usize,
    /// Duplicate entries removed while preserving first-seen order.
    pub duplicates_removed: usize,
}

/// Strip an inline comment only when `#` is preceded by whitespace.
///
/// BIP-380 descriptors carry an 8-character checksum appended directly with `#`
/// (e.g. `wpkh(xpub.../0/*)#abcdef12`), so a `#` immediately following a
/// non-whitespace character MUST be preserved.
fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace() {
            return line[..i].trim_end();
        }
    }
    line
}

/// Parse batch descriptor/xpub file contents from a string.
///
/// Rules:
/// - Strips a leading UTF-8 BOM if present.
/// - Ignores blank lines and full-line `#` comments.
/// - Strips whitespace-prefixed inline `# comments` while preserving BIP-380 `#checksum`.
/// - Deduplicates identical entries while preserving first-seen order.
pub fn parse_batch_str(contents: &str) -> Result<BatchInput, VersoError> {
    let cleaned = contents.strip_prefix('\u{FEFF}').unwrap_or(contents);
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut total_lines = 0usize;
    let mut blank_lines_skipped = 0usize;
    let mut comment_lines_skipped = 0usize;
    let mut duplicates_removed = 0usize;

    for raw_line in cleaned.lines() {
        total_lines += 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            blank_lines_skipped += 1;
            continue;
        }
        if trimmed.starts_with('#') {
            comment_lines_skipped += 1;
            continue;
        }

        let entry = strip_inline_comment(trimmed).trim();
        if entry.is_empty() {
            blank_lines_skipped += 1;
            continue;
        }

        if seen.insert(entry.to_string()) {
            entries.push(entry.to_string());
        } else {
            duplicates_removed += 1;
        }
    }

    if entries.is_empty() {
        return Err(VersoError::DescriptorParse(
            "batch file contains no descriptors or keys".into(),
        ));
    }

    Ok(BatchInput {
        entries,
        total_lines,
        blank_lines_skipped,
        comment_lines_skipped,
        duplicates_removed,
    })
}

/// Load and parse a batch descriptor/xpub file from disk.
pub fn load_batch_file(path: &Path) -> Result<BatchInput, VersoError> {
    let contents = std::fs::read_to_string(path).map_err(|e| {
        VersoError::InvalidConfig(format!(
            "failed to read batch file '{}': {}",
            path.display(),
            e
        ))
    })?;
    parse_batch_str(&contents)
}

/// Merge CLI positional descriptors and batch file entries, deduplicating
/// while preserving first-seen order.
///
/// Returns `(merged_entries, duplicates_removed)`.
pub fn merge_and_dedup_descriptors(
    cli_descriptors: &[String],
    batch_entries: &[String],
) -> (Vec<String>, usize) {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    let mut duplicates_removed = 0usize;

    for raw in cli_descriptors.iter().chain(batch_entries.iter()) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            merged.push(trimmed.to_string());
        } else {
            duplicates_removed += 1;
        }
    }

    (merged, duplicates_removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_batch_ignores_comments_and_blank_lines() {
        let input = r#"
# Portfolio wallets
   # Indented comment

wpkh(tpubA/0/*)
   tr(tpubB/<0;1>/*)   

# End of file
"#;
        let parsed = parse_batch_str(input).unwrap();
        assert_eq!(parsed.entries, vec!["wpkh(tpubA/0/*)", "tr(tpubB/<0;1>/*)"]);
        assert_eq!(parsed.comment_lines_skipped, 3);
        assert_eq!(parsed.blank_lines_skipped, 3);
        assert_eq!(parsed.duplicates_removed, 0);
    }

    #[test]
    fn test_parse_batch_preserves_bip380_checksum_and_strips_inline_comment() {
        let input = "wpkh(tpubA/0/*)#12345678
tr(tpubB/<0;1>/*)#abcdef90 # Taproot vault
zpub123	# Cold storage
";
        let parsed = parse_batch_str(input).unwrap();
        assert_eq!(
            parsed.entries,
            vec![
                "wpkh(tpubA/0/*)#12345678",
                "tr(tpubB/<0;1>/*)#abcdef90",
                "zpub123",
            ]
        );
    }

    #[test]
    fn test_parse_batch_deduplicates_preserving_order() {
        let input = "wpkh(tpubA/0/*)
tr(tpubB/0/*)
  wpkh(tpubA/0/*)  
tr(tpubB/0/*) # dup
wpkh(tpubC/0/*)
";
        let parsed = parse_batch_str(input).unwrap();
        assert_eq!(
            parsed.entries,
            vec!["wpkh(tpubA/0/*)", "tr(tpubB/0/*)", "wpkh(tpubC/0/*)"]
        );
        assert_eq!(parsed.duplicates_removed, 2);
    }

    #[test]
    fn test_parse_batch_strips_utf8_bom() {
        let input = "\u{FEFF}wpkh(tpubA/0/*)
";
        let parsed = parse_batch_str(input).unwrap();
        assert_eq!(parsed.entries, vec!["wpkh(tpubA/0/*)"]);
    }

    #[test]
    fn test_parse_batch_empty_or_comments_only_errors() {
        assert!(parse_batch_str("").is_err());
        assert!(parse_batch_str("   \n# only comments\n\n").is_err());
    }

    #[test]
    fn test_load_batch_file_missing_returns_error() {
        let err =
            load_batch_file(Path::new("/tmp/verso_nonexistent_batch_file_12345.txt")).unwrap_err();
        assert!(matches!(err, VersoError::InvalidConfig(_)));
    }

    #[test]
    fn test_merge_and_dedup_descriptors() {
        let cli = vec!["wpkh(a/0/*)".to_string(), "tr(b/0/*)".to_string()];
        let batch = vec![
            "tr(b/0/*)".to_string(),
            "wpkh(c/0/*)".to_string(),
            "  wpkh(a/0/*) ".to_string(),
        ];
        let (merged, dups) = merge_and_dedup_descriptors(&cli, &batch);
        assert_eq!(merged, vec!["wpkh(a/0/*)", "tr(b/0/*)", "wpkh(c/0/*)"]);
        assert_eq!(dups, 2);
    }
}
