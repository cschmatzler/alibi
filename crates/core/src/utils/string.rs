//! Better Auth word case conversion.

use regex::Regex;
use std::sync::LazyLock;

fn words(input: &str) -> Vec<&str> {
    static WORDS: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"([\p{Ll}0-9]+)|(\p{Lu}+)|(\p{Lo}+)").ok());
    let Some(regex) = WORDS.as_ref() else {
        return Vec::new();
    };
    let mut groups = regex.captures_iter(input).peekable();
    let mut words = Vec::new();
    while let Some(group) = groups.next() {
        if let Some(upper) = group.get(2)
            && let Some(lower) = groups.peek().and_then(|next| next.get(1))
            && upper.end() == lower.start()
            && !lower.as_str().as_bytes()[0].is_ascii_digit()
            && let Some((last, _)) = upper.as_str().char_indices().next_back()
        {
            // The final uppercase letter starts the following mixed-case word.
            if last != 0 {
                words.push(&upper.as_str()[..last]);
            }
            words.push(&input[upper.start() + last..lower.end()]);
            _ = groups.next();
        } else if let Some(word) = group.get(0) {
            words.push(word.as_str());
        }
    }
    words
}

fn uppercase_first(word: &str, lowercase_tail: bool) -> String {
    let mut characters = word.chars();
    let Some(first) = characters.next() else {
        return String::new();
    };
    let mut result = String::new();
    // The corresponding JavaScript operations uppercase only the first code
    // unit. A leading supplementary-plane character retains both surrogates.
    if first.len_utf16() == 1 {
        result.extend(first.to_uppercase());
    } else {
        result.push(first);
    }
    if lowercase_tail {
        result.push_str(&characters.as_str().to_lowercase());
    } else {
        result.push_str(characters.as_str());
    }
    result
}

/// Uppercase the first character and retain the remaining spelling.
#[must_use]
pub fn capitalize_first_letter(input: &str) -> String {
    uppercase_first(input, false)
}

/// Convert words to lowercase and separate them with underscores.
#[must_use]
pub fn to_snake_case(input: &str) -> String {
    words(&input.replace(['\'', '\u{2019}'], ""))
        .into_iter()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join("_")
}

/// Convert words to lowercase and separate them with hyphens.
#[must_use]
pub fn to_kebab_case(input: &str) -> String {
    words(&input.replace(['\'', '\u{2019}'], ""))
        .into_iter()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

/// Lowercase the first word and start subsequent words with an uppercase letter.
#[must_use]
pub fn to_camel_case(input: &str) -> String {
    let input = input.replace(['\'', '\u{2019}'], "");
    let words = words(&input);
    let mut words = words.into_iter();
    let mut result = words.next().map_or_else(String::new, str::to_lowercase);
    for word in words {
        result.push_str(&uppercase_first(word, false));
    }
    result
}

/// Convert every word to an uppercase initial followed by lowercase letters.
#[must_use]
pub fn to_pascal_case(input: &str) -> String {
    let input = input.replace(['\'', '\u{2019}'], "");
    words(&input)
        .into_iter()
        .map(|word| uppercase_first(word, true))
        .collect()
}
