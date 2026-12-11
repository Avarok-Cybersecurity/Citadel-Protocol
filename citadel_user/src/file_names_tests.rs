use super::sanitize_file_name;

fn safe(raw: &str) -> String {
    sanitize_file_name(raw, "file")
}

#[test]
fn a_path_becomes_the_name_at_its_end() {
    for (raw, name) in [
        ("plain.txt", "plain.txt"),
        ("photos/vacation.jpg", "vacation.jpg"),
        ("../../../etc/passwd", "passwd"),
        ("C:\\fakepath\\file.txt", "file.txt"),
        ("a/b/", "b"),
        ("dir\\sub\\", "sub"),
    ] {
        assert_eq!(safe(raw), name, "{raw:?}");
    }
}

#[test]
fn a_name_shows_as_what_it_is() {
    for (raw, name) in [
        ("report\u{202E}gpj.exe", "reportgpj.exe"),
        ("a\u{200B}b\u{FEFF}.txt", "ab.txt"),
        ("x\u{2066}y\u{2060}z.bin", "xyz.bin"),
        ("a\u{0}b\u{7}.txt", "ab.txt"),
        ("a<b>c:d|e?.txt", "abcde.txt"),
        ("report.  ", "report"),
    ] {
        assert_eq!(safe(raw), name, "{raw:?}");
    }
}

#[test]
fn nothing_usable_is_the_fallback() {
    for raw in ["", "/", "..", "\u{0}\u{1}", "\u{202E}\u{200B}", " . "] {
        assert_eq!(safe(raw), "file", "{raw:?}");
    }
}

#[test]
fn a_reserved_device_name_is_prefixed() {
    for (raw, name) in [
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("aux .txt", "_aux .txt"),
        ("CONSOLE.txt", "CONSOLE.txt"),
        ("com10", "com10"),
    ] {
        assert_eq!(safe(raw), name, "{raw:?}");
    }
}

#[test]
fn a_long_name_is_cut_at_255_bytes_between_characters() {
    assert_eq!(safe(&"a".repeat(300)).len(), 255);
    let multibyte = safe(&"\u{00E9}".repeat(200));
    assert_eq!(multibyte.len(), 254);
    assert!(multibyte.chars().all(|c| c == '\u{00E9}'));
    let reserved = safe(&format!("CON.{}", "a".repeat(300)));
    assert!(reserved.starts_with("_CON.") && reserved.len() == 255);
}
