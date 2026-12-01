use alibi_core::utils::javascript::{is_whitespace, trim};
use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;

#[expect(clippy::expect_used, reason = "constant commit header pattern")]
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([A-Za-z0-9_]*)(?:\(([^\r\n\u{2028}\u{2029}]*)\))?(!)?: ([^\r\n\u{2028}\u{2029}]*)$",
    )
    .expect("valid commit header pattern")
});

#[derive(Serialize)]
pub(super) struct ConventionalHeader {
    #[serde(rename = "type")]
    pub kind: String,
    pub scope: String,
    pub subject: String,
    pub breaking: bool,
}

pub(super) fn parse(message: &str) -> Result<ConventionalHeader, String> {
    let fallback = trim(message);
    if fallback.is_empty() {
        return Err("Expected a raw commit".to_owned());
    }
    let mut lines = message
        .trim_matches(['\r', '\n'])
        .lines()
        .filter(|line| !line.trim_start_matches(is_whitespace).starts_with("gpg:"));
    let mut header = lines.next().unwrap_or_default().to_owned();
    let mut kind = String::new();
    let mut scope = String::new();
    let mut subject = String::new();
    if let Some(matches) = HEADER.captures(&header) {
        kind.push_str(&matches[1]);
        if let Some(capture) = matches.get(2) {
            scope.push_str(capture.as_str());
        }
        subject.push_str(&matches[4]);
    }

    let mut note = false;
    let mut field = None;
    for line in lines {
        if let Some(key) = field_marker(line) {
            field = Some(key);
            continue;
        }
        match field {
            Some("type") => append_line(&mut kind, line),
            Some("scope") => append_line(&mut scope, line),
            Some("subject") => append_line(&mut subject, line),
            Some("header") => append_line(&mut header, line),
            Some("notes") => return Err("commit.notes.forEach is not a function".to_owned()),
            None => note |= breaking_note(line),
            Some(_) => {}
        }
    }

    let breaking = note
        || HEADER
            .captures(&header)
            .is_some_and(|captures| captures.get(3).is_some());
    Ok(ConventionalHeader {
        kind,
        scope,
        subject: if subject.is_empty() {
            fallback.to_owned()
        } else {
            subject
        },
        breaking,
    })
}

fn append_line(value: &mut String, line: &str) {
    if !value.is_empty() {
        value.push('\n');
    }
    value.push_str(line);
}

fn field_marker(line: &str) -> Option<&str> {
    let field = line.strip_prefix('-')?.strip_suffix('-')?;
    (!field.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        && field
            .bytes()
            .any(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(field)
}

fn breaking_note(line: &str) -> bool {
    let note = if let Some(after_star) = line.strip_prefix('*')
        && after_star.starts_with(is_whitespace)
    {
        after_star.trim_start_matches(is_whitespace)
    } else {
        line
    };
    note.split_once(':').is_some_and(|(label, _)| {
        label.eq_ignore_ascii_case("BREAKING CHANGE")
            || label.eq_ignore_ascii_case("BREAKING-CHANGE")
    })
}
