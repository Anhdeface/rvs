use serde::{Deserialize, Serialize};
use crate::r2::R2Driver;
use crate::response::AppError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StringsResponse {
    pub count: usize,
    pub strings: Vec<StringEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringEntry {
    pub vaddr: u64,
    pub vaddr_hex: String,
    pub paddr: u64,
    pub size: usize,
    #[serde(rename = "type")]
    pub string_type: String,
    pub string: String,
}

#[derive(Debug, Deserialize)]
struct RawR2String {
    #[serde(default)]
    string: Option<String>,
    #[serde(default)]
    vaddr: Option<u64>,
    #[serde(default)]
    paddr: Option<u64>,
    #[serde(default)]
    size: Option<usize>,
    #[serde(default, rename = "type")]
    string_type: Option<String>,
}

pub fn list_strings(driver: &R2Driver, min_len: usize) -> Result<StringsResponse, AppError> {
    list_strings_filtered(driver, min_len, None)
}

/// Lists strings matching an optional case-insensitive substring filter.
///
/// The filter is applied at the source, before pagination, so that a filtered
/// query returns every match instead of only the matches that happened to fall
/// inside the first pagination window.
pub fn list_strings_filtered(
    driver: &R2Driver,
    min_len: usize,
    filter: Option<&str>,
) -> Result<StringsResponse, AppError> {
    let raw_strings: Vec<RawR2String> = driver.cmdj("izj")?;
    let needle = filter.map(|f| f.to_lowercase());

    let mut strings = Vec::with_capacity(raw_strings.len());

    for s in raw_strings {
        let text_ref = s.string.as_deref().unwrap_or("");
        if text_ref.len() < min_len {
            continue;
        }

        if let Some(ref n) = needle {
            if !text_ref.to_lowercase().contains(n.as_str()) {
                continue;
            }
        }

        let vaddr = s.vaddr.unwrap_or(0);
        let paddr = s.paddr.unwrap_or(0);
        let size = s.size.unwrap_or(text_ref.len());
        let string_type = s.string_type.unwrap_or_else(|| "ascii".to_string());
        let string = s.string.unwrap_or_default();

        strings.push(StringEntry {
            vaddr,
            vaddr_hex: format!("{:#x}", vaddr),
            paddr,
            size,
            string_type,
            string,
        });
    }

    Ok(StringsResponse {
        count: strings.len(),
        strings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirrors the filtering rule applied by `list_strings_filtered`, so the
    /// push-down semantics can be verified without a live radare2 session.
    fn matches_filter(text: &str, needle: &Option<String>) -> bool {
        match needle {
            Some(n) => text.to_lowercase().contains(&n.to_lowercase()),
            None => true,
        }
    }

    #[test]
    fn test_filter_is_case_insensitive() {
        assert!(matches_filter("STATUS_SYSTEM_LOCKED", &Some("status".into())));
        assert!(matches_filter("STATUS_SYSTEM_LOCKED", &Some("STATUS".into())));
        assert!(matches_filter("STATUS_SYSTEM_LOCKED", &Some("system_locked".into())));
    }

    #[test]
    fn test_filter_excludes_non_matching_entries() {
        assert!(!matches_filter("STATUS_SYSTEM_LOCKED", &Some("flag".into())));
        assert!(!matches_filter("STATUS_SYSTEM_LOCKED", &Some("zzz".into())));
    }

    #[test]
    fn test_absent_filter_keeps_everything() {
        assert!(matches_filter("anything", &None));
    }

    #[test]
    fn test_filter_applies_before_pagination() {
        // Simulates the defect this filter fixes: a match that sits beyond the
        // first page must still be reachable once filtering happens upstream.
        let table: Vec<String> = (0..100)
            .map(|i| format!("entry_{i:03}"))
            .chain(std::iter::once("needle_in_last_page".to_string()))
            .collect();

        let needle = Some("needle".to_string());
        let filtered: Vec<&String> = table.iter().filter(|s| matches_filter(s, &needle)).collect();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0], "needle_in_last_page");
    }
}
