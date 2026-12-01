use ::markdown::{ParseOptions, mdast::Node, to_mdast};
use alibi_core::utils::javascript::is_whitespace;
pub(super) use alibi_core::utils::javascript::trim;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

pub(super) fn unsupported_inline(value: &str) -> bool {
    value.contains(['\n', '\r'])
        || to_mdast(value, &ParseOptions::gfm()).map_or(true, |node| unsupported(&node, false))
}

pub(in crate::release) fn unsupported_description(value: &str) -> bool {
    to_mdast(value, &ParseOptions::gfm()).map_or(true, |node| unsupported(&node, true))
}

fn unsupported(node: &Node, description: bool) -> bool {
    let allowed = match node {
        Node::Root(_) | Node::Paragraph(_) | Node::InlineCode(_) => true,
        Node::Text(text) => !text.value.contains('@') && !contains_gfm_url(&text.value),
        Node::Break(_) | Node::Emphasis(_) | Node::Strong(_) => description,
        Node::List(list) => description && !list.ordered,
        Node::ListItem(item) => description && item.checked.is_none(),
        _ => false,
    };
    !allowed
        || node
            .children()
            .is_some_and(|children| children.iter().any(|child| unsupported(child, description)))
}

fn contains_gfm_url(text: &str) -> bool {
    // The pinned mdast extension rechecks decoded text after tokenization.
    #[expect(clippy::expect_used, reason = "constant GFM URL pattern")]
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(^|[^A-Za-z0-9])(?:(?i-u:https?)://([A-Za-z0-9_-]*\.[A-Za-z0-9_.-]*)|(?i-u:www)(\.[A-Za-z0-9_.-]*))[^\t\r\n ]*")
            .expect("valid GFM URL pattern")
    });
    #[expect(clippy::expect_used, reason = "constant Unicode category pattern")]
    static PUNCTUATION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{P}\p{S}]").expect("valid Unicode category pattern"));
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
    let Ok(Node::Root(root)) = to_mdast(value, &ParseOptions::gfm()) else {
        return Vec::new();
    };
    root.children
        .into_iter()
        .filter_map(|node| match node {
            Node::Paragraph(paragraph) => Some(paragraph.children),
            _ => None,
        })
        .flatten()
        .filter_map(|child| match child {
            Node::InlineCode(code) => Some(code.value),
            _ => None,
        })
        .collect()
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
