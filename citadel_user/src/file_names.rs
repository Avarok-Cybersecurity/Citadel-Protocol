//! A file name as it came from somewhere else, made safe to store and to show.

/// Windows device names reserved by the OS (case-insensitive, with or without an extension).
/// Creating a file with one of these stems fails cryptically there; they are prefixed, so a file
/// lands the same on every platform.
const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// The longest name ext4, APFS, NTFS and OPFS take.
const MAX_FILE_NAME_BYTES: usize = 255;

/// Reduces `raw` to one safe path component, or `fallback` when nothing usable remains.
///
/// 1. Strips directory components, split on BOTH separators whatever the host: a Windows path
///    (`C:\fakepath\file.txt`, what a browser's file input reports) is no single component.
/// 2. Drops control characters, the characters Windows forbids in names (`< > : " / \ | ? *`),
///    and deceptive Unicode formatting (bidirectional overrides, zero-width marks, the BOM):
///    `report\u{202E}gpj.exe` must not show as `reportexe.jpg`.
/// 3. Trims the trailing dots and spaces Windows rejects, prefixes its reserved device names,
///    and cuts the name at 255 bytes, on a character boundary and before its extension.
pub fn sanitize_file_name(raw: &str, fallback: &str) -> String {
    let base = raw
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !is_deceptive_format_char(*c)
                && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches('.').trim_end();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed).trim_end();
    let reserved = WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(stem));
    let name = match reserved {
        true => format!("_{trimmed}"),
        false => trimmed.to_string(),
    };
    numbered_file_name(&name, 0)
}

/// The longest extension kept whole when a name is cut; more than this is not one.
const MAX_EXTENSION_BYTES: usize = 32;

/// `name` with ` (number)` before its extension, or as it is for 0, cut to the longest a name may
/// be without losing either.
pub fn numbered_file_name(name: &str, number: u32) -> String {
    let (stem, extension) = split_extension(name);
    let end = match number {
        0 => extension.to_string(),
        _ => format!(" ({number}){extension}"),
    };
    let stem = truncate_on_char_boundary(stem, MAX_FILE_NAME_BYTES - end.len());
    format!("{stem}{end}")
}

/// `name` before its extension, and the extension with its dot, or nothing where it has none.
fn split_extension(name: &str) -> (&str, &str) {
    let dot = name.rfind('.').filter(|dot| {
        let extension = &name[dot + 1..];
        *dot > 0
            && !extension.is_empty()
            && extension.len() <= MAX_EXTENSION_BYTES
            && extension.chars().all(char::is_alphanumeric)
    });
    name.split_at(dot.unwrap_or(name.len()))
}

/// Formatting characters that do not render as themselves, so they change how a name looks
/// without changing the file it names.
fn is_deceptive_format_char(c: char) -> bool {
    matches!(c,
        // Bidirectional formatting: embeddings, overrides, isolates, marks.
        '\u{202A}'..='\u{202E}'   // LRE, RLE, PDF, LRO, RLO
        | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
        | '\u{200E}' | '\u{200F}' // LRM, RLM
        | '\u{061C}'              // Arabic letter mark
        // Zero-width and invisible separators, and the byte-order mark.
        | '\u{200B}'..='\u{200D}' // ZWSP, ZWNJ, ZWJ
        | '\u{2060}'              // word joiner
        | '\u{FEFF}'              // zero-width no-break space / BOM
    )
}

/// At most `max_bytes` of `s`, without splitting a character.
fn truncate_on_char_boundary(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
#[path = "file_names_tests.rs"]
mod tests;
