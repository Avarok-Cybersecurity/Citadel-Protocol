use super::{numbered_file_name, sanitize_file_name};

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
    // What a file is, is the part that must not be cut.
    let photo = safe(&format!("{}.png", "a".repeat(300)));
    assert_eq!(photo, format!("{}.png", "a".repeat(251)));
}

#[test]
fn a_number_goes_before_the_extension() {
    for (name, second) in [
        ("photo.png", "photo (1).png"),
        ("notes", "notes (1)"),
        (".env", ".env (1)"),
        ("v1.0 final draft", "v1.0 final draft (1)"),
        ("photo (1).png", "photo (1) (1).png"),
    ] {
        assert_eq!(numbered_file_name(name, 1), second);
        assert_eq!(numbered_file_name(name, 0), name);
    }
    assert_eq!(numbered_file_name("photo.png", 12), "photo (12).png");
}

#[test]
fn a_numbered_name_is_as_long_as_names_may_be_and_no_longer() {
    for longest in [
        format!("{}.png", "a".repeat(251)),
        format!("{}.png", "\u{00E9}".repeat(125)),
        "a".repeat(255),
    ] {
        let numbered = numbered_file_name(&longest, 1000);
        assert!(numbered.len() <= 255 && numbered.len() > 250, "{numbered}");
        assert!(numbered.contains(" (1000)"));
        assert_eq!(numbered.ends_with(").png"), longest.ends_with(".png"));
        assert_ne!(numbered, longest);
    }
}
