use ::markdown::{
    ParseOptions,
    mdast::{InlineCode, Link, Node, Text},
    to_mdast,
    unist::Position,
};
use alibi_core::utils::javascript::is_whitespace;
pub(super) use alibi_core::utils::javascript::trim;
use regex::Regex;
use std::sync::LazyLock;
use std::{borrow::Cow, collections::HashSet};

pub(super) fn unsupported_inline(value: &str) -> bool {
    value.contains(['\n', '\r']) || unsupported_markdown(value, false)
}

pub(in crate::release) fn unsupported_description(value: &str) -> bool {
    unsupported_markdown(value, true)
}

fn markdown_input(value: &str) -> Cow<'_, str> {
    if value.contains('\0') {
        Cow::Owned(value.replace('\0', "\u{fffd}"))
    } else {
        Cow::Borrowed(value)
    }
}

fn unsupported_markdown(value: &str, description: bool) -> bool {
    let source = markdown_input(value);
    to_mdast(&source, &ParseOptions::gfm()).map_or(true, |node| {
        unsupported(&node, &source, description, &mut 0)
    })
}

fn unsupported(node: &Node, source: &str, description: bool, labels: &mut usize) -> bool {
    match node {
        Node::Paragraph(paragraph) => {
            let mut labels = 0;
            return paragraph
                .children
                .iter()
                .any(|child| unsupported(child, source, description, &mut labels));
        }
        Node::Link(link) => return unsupported_link(link, source, *labels != 0),
        Node::Text(text) => return unsupported_text(text, source, labels),
        _ => {}
    }
    let allowed = match node {
        Node::Root(_) | Node::InlineCode(_) => true,
        Node::Break(_) | Node::Emphasis(_) | Node::Strong(_) => description,
        Node::List(list) => description && !list.ordered,
        Node::ListItem(item) => description && item.checked.is_none(),
        _ => false,
    };
    !allowed
        || node.children().is_some_and(|children| {
            children
                .iter()
                .any(|child| unsupported(child, source, description, labels))
        })
}

#[expect(clippy::expect_used, reason = "constant Unicode category pattern")]
static PUNCTUATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{P}\p{S}]").expect("valid Unicode category pattern"));

#[expect(clippy::expect_used, reason = "constant protocol pattern")]
static HTTP_PROTOCOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u:https?)://").expect("valid protocol pattern"));

fn source_text<'a>(source: &'a str, position: Option<&Position>) -> Option<(&'a str, &'a str)> {
    let position = position?;
    Some((
        source.get(..position.start.offset)?,
        source.get(position.start.offset..position.end.offset)?,
    ))
}

fn has_trailing_escape(prefix: &str) -> bool {
    prefix
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'\\')
        .count()
        % 2
        != 0
}

fn track_open_labels(text: &str, labels: &mut usize, mut escaped: bool) {
    for byte in text.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b'[' => *labels += 1,
            b']' => *labels = labels.saturating_sub(1),
            _ => {}
        }
    }
}

fn unsupported_link(link: &Link, source: &str, inside_label: bool) -> bool {
    let Some((prefix, literal)) = source_text(source, link.position.as_ref()) else {
        return true;
    };
    if literal.starts_with(['[', '<']) {
        return true;
    }
    // The pinned tokenizer rejects a leading punctuation character in an HTTP domain.
    let punctuation = HTTP_PROTOCOL
        .find(literal)
        .filter(|protocol| protocol.start() == 0)
        .and_then(|protocol| literal.get(protocol.end()..))
        .and_then(|domain| domain.chars().next())
        .is_some_and(|first| {
            first.len_utf16() == 1 && PUNCTUATION.is_match(first.encode_utf8(&mut [0; 4]))
        });
    if punctuation || inside_label {
        return decoded_literal_url(&source[prefix.len()..]);
    }
    true
}

fn decoded_literal_url(source: &str) -> bool {
    let token = source
        .split([' ', '\t', '\r', '\n'])
        .next()
        .unwrap_or_default();
    let Ok(Node::Root(root)) = parse_without_literal_links(token) else {
        return false;
    };
    matches!(root.children.first(), Some(Node::Paragraph(paragraph))
        if matches!(paragraph.children.first(), Some(Node::Text(text))
            if text.value.contains('@') || contains_gfm_url(&text.value)))
}

fn parse_without_literal_links(source: &str) -> Result<Node, ::markdown::message::Message> {
    let mut options = ParseOptions::gfm();
    options.constructs.gfm_autolink_literal = false;
    to_mdast(source, &options)
}

fn unsupported_text(text: &Text, source: &str, labels: &mut usize) -> bool {
    if text.value.contains('@') || contains_gfm_url(&text.value) {
        return true;
    }
    let Some((prefix, literal)) = source_text(source, text.position.as_ref()) else {
        return false;
    };
    // The JavaScript tokenizer sees an astral character as two nonpunctuation units.
    let mut start = 0;
    let mut escaped = has_trailing_escape(prefix);
    for protocol in HTTP_PROTOCOL.find_iter(literal) {
        let before = &literal[start..protocol.start()];
        track_open_labels(before, labels, escaped);
        let preceding = if protocol.start() == 0 {
            prefix
        } else {
            &literal[..protocol.start()]
        };
        if *labels == 0
            && !preceding
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphabetic)
            && literal[protocol.end()..]
                .chars()
                .next()
                .is_some_and(|first| first.len_utf16() == 2)
        {
            return true;
        }
        start = protocol.end();
        escaped = false;
    }
    track_open_labels(&literal[start..], labels, escaped);
    false
}

fn contains_gfm_url(text: &str) -> bool {
    // The pinned mdast extension rechecks decoded text after tokenization.
    #[expect(clippy::expect_used, reason = "constant GFM URL pattern")]
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(^|[^A-Za-z0-9])(?:(?i-u:https?)://([A-Za-z0-9_-]*\.[A-Za-z0-9_.-]*)|(?i-u:www)(\.[A-Za-z0-9_.-]*))[^\t\r\n ]*")
            .expect("valid GFM URL pattern")
    });
    URL.captures_iter(text).any(|captures| {
        let previous = captures.get(1).map_or("", |value| value.as_str());
        if !previous.chars().next().is_none_or(|character| {
            character.len_utf16() == 1
                && (is_whitespace(character) || PUNCTUATION.is_match(previous))
        }) {
            return false;
        }
        let http = captures.get(2).map(|value| value.as_str());
        if http.is_some_and(|domain| {
            !domain
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        }) {
            return false;
        }
        let domain = http.or_else(|| captures.get(3).map(|value| value.as_str()));
        domain.is_some_and(|domain| {
            domain.rsplit('.').take(2).all(|part| {
                part.is_empty()
                    || (!part.contains('_')
                        && part.bytes().any(|byte| byte.is_ascii_alphanumeric()))
            })
        })
    })
}

pub(super) fn inline_code(value: &str) -> Vec<String> {
    let source = markdown_input(value);
    let Ok(Node::Root(root)) = to_mdast(&source, &ParseOptions::gfm()) else {
        return Vec::new();
    };
    let codes = root
        .children
        .into_iter()
        .filter_map(|node| match node {
            Node::Paragraph(paragraph) => Some(paragraph.children),
            _ => None,
        })
        .flatten()
        .filter_map(|child| match child {
            Node::InlineCode(code) => Some(code),
            _ => None,
        })
        .collect::<Vec<_>>();
    // A literal autolink must not consume the closing bracket of an explicit link.
    let explicit = (!codes.is_empty() && source.contains('[') && source.contains(']'))
        .then(|| parse_without_literal_links(&source).ok())
        .flatten();
    codes
        .into_iter()
        .filter(|code| {
            explicit
                .as_ref()
                .zip(code.position.as_ref())
                .is_none_or(|(node, code)| !inside_explicit_link(node, code))
        })
        .map(|code| code_text(code, &source))
        .collect()
}

fn inside_explicit_link(node: &Node, code: &Position) -> bool {
    if node.position().is_some_and(|position| {
        code.start.offset < position.start.offset || position.end.offset < code.end.offset
    }) {
        return false;
    }
    matches!(node, Node::Link(_) | Node::LinkReference(_))
        || node
            .children()
            .is_some_and(|nodes| nodes.iter().any(|node| inside_explicit_link(node, code)))
}

fn code_text(code: InlineCode, source: &str) -> String {
    if !code.value.contains(['\r', '\n']) {
        return code.value;
    }
    let trimmed_by_parser = source_text(source, code.position.as_ref()).is_some_and(|(_, span)| {
        let contents = span.trim_matches('`');
        contents.starts_with(' ') && contents.ends_with(' ')
    });
    let code_has_data = code
        .value
        .bytes()
        .any(|byte| !matches!(byte, b' ' | b'\r' | b'\n'));
    if trimmed_by_parser && !code_has_data {
        return format!(" {} ", code.value);
    }
    if code_has_data
        && !trimmed_by_parser
        && let Some(stripped) = code
            .value
            .strip_prefix("\r\n")
            .or_else(|| code.value.strip_prefix([' ', '\r', '\n']))
        && let Some(stripped) = stripped
            .strip_suffix("\r\n")
            .or_else(|| stripped.strip_suffix([' ', '\r', '\n']))
    {
        return stripped.to_owned();
    }
    code.value
}

pub(super) fn untrusted_inline(value: &str) -> String {
    let inline = value
        .split(['\r', '\n'])
        .map(trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if !unsupported_inline(&inline) {
        return inline;
    }
    let runs: HashSet<_> = inline
        .split(|character| character != '`')
        .map(str::len)
        .collect();
    let mut fence_len = 1;
    while runs.contains(&fence_len) {
        fence_len += 1;
    }
    let fence = "`".repeat(fence_len);
    if inline.starts_with('`') || inline.ends_with('`') {
        format!("{fence} {inline} {fence}")
    } else {
        format!("{fence}{inline}{fence}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_copy_matches_literal_link_and_label_parsing() {
        for (text, rejected) in [
            ("\0www.example.invalid", true),
            ("https://-a.b", false),
            ("https://.a", false),
            ("https://💡.a", true),
            ("[see https://a", false),
            ("[https://a&#46;b", true),
            (r"\[https://💡", true),
            (r"\\[https://💡", false),
        ] {
            assert_eq!(unsupported_inline(text), rejected, "{text:?}");
            assert_eq!(unsupported_description(text), rejected, "{text:?}");
            let expected = if rejected {
                format!("`{text}`")
            } else {
                text.to_owned()
            };
            assert_eq!(untrusted_inline(text), expected, "{text:?}");
        }
    }

    #[test]
    fn inline_code_respects_commonmark_padding_and_explicit_links() {
        for (text, codes) in [
            ("a `\0`", &["\u{fffd}"][..]),
            ("a ``\r\na `` z", &["a"]),
            ("a ``\r\na`` z", &["\r\na"]),
            ("a `` \r\n `` z", &[" \r\n "]),
            ("[foo `[` www.[a]](link)", &[]),
            ("text `a` [other www.[a]](link)", &["a"]),
            ("http://a/`b`", &[]),
        ] {
            assert_eq!(inline_code(text), codes, "{text:?}");
        }
    }
}
