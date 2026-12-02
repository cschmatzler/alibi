// Adapted from Node v24.20.0's V8 date parser (deps/v8/src/date/dateparser*).
// Copyright 2011 and 2014, the V8 project authors. See parse.LICENSE.

//! Date parsing compatible with Node's V8 runtime.

use crate::utils::javascript::is_whitespace;
use chrono::{DateTime, Local, TimeZone};

#[must_use]
pub fn parse_date_millis(value: &str) -> Option<i64> {
    let mut tokens = Scanner::new(value);
    let mut parts = DateParts::default();
    let iso = match parse_iso_prefix(&mut tokens, &mut parts)? {
        IsoPrefix::Complete => true,
        IsoPrefix::Legacy(first) => {
            parse_legacy(first, &mut tokens, &mut parts)?;
            false
        }
    };
    parts.millis(iso)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    End,
    Number(i64, usize),
    Symbol(char),
    Month(i64),
    Zone(i64),
    Zulu,
    TimeSeparator,
    Meridiem(i64),
    Word,
    Space,
    Other,
}

impl Token {
    fn sign(self) -> Option<i64> {
        match self {
            Self::Symbol('+') => Some(1),
            Self::Symbol('-') => Some(-1),
            _ => None,
        }
    }
}

struct Scanner<'a> {
    input: &'a str,
    next: Token,
}

impl<'a> Scanner<'a> {
    fn new(input: &'a str) -> Self {
        let input = input.split_once('\0').map_or(input, |(prefix, _)| prefix);
        let mut scanner = Self {
            input,
            next: Token::End,
        };
        scanner.next = scanner.scan();
        scanner
    }

    fn take(&mut self) -> Token {
        let next = self.next;
        self.next = self.scan();
        next
    }

    fn skip(&mut self, symbol: char) -> bool {
        if self.next != Token::Symbol(symbol) {
            return false;
        }
        _ = self.take();
        true
    }

    fn fixed_number(&mut self, width: usize, min: i64, max: i64) -> Option<i64> {
        match self.next {
            Token::Number(number, length) if length == width && (min..=max).contains(&number) => {
                _ = self.take();
                Some(number)
            }
            _ => None,
        }
    }

    fn scan(&mut self) -> Token {
        let Some(first) = self.input.chars().next() else {
            return Token::End;
        };
        if first.is_ascii_digit() {
            let end = self.input.bytes().take_while(u8::is_ascii_digit).count();
            let digits = &self.input[..end];
            self.input = &self.input[end..];
            let number = digits
                .trim_start_matches('0')
                .bytes()
                .take(9)
                .fold(0, |value, digit| value * 10 + i64::from(digit - b'0'));
            return Token::Number(number, end);
        }
        if matches!(first, ':' | '-' | '+' | '.' | ')') {
            self.input = &self.input[1..];
            return Token::Symbol(first);
        }
        if is_word_char(first) {
            let end = self
                .input
                .find(|character| !is_word_char(character))
                .unwrap_or(self.input.len());
            let word = &self.input[..end];
            self.input = &self.input[end..];
            return word_token(word);
        }
        self.input = &self.input[first.len_utf8()..];
        if is_whitespace(first) {
            return Token::Space;
        }
        if first == '(' {
            let mut depth = 1usize;
            let end = self.input.char_indices().find_map(|(index, character)| {
                match character {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => return None,
                }
                (depth == 0).then_some(index + 1)
            });
            self.input = end.map_or("", |index| &self.input[index..]);
        }
        Token::Other
    }
}

fn is_word_char(character: char) -> bool {
    character >= 'A' && (!is_whitespace(character) || matches!(character, '\u{2028}' | '\u{2029}'))
}

fn word_token(word: &str) -> Token {
    if let Some(prefix) = word.get(..3)
        && let Some(month) = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ]
        .iter()
        .zip(1..)
        .find_map(|(name, month)| prefix.eq_ignore_ascii_case(name).then_some(month))
    {
        return Token::Month(month);
    }
    if word.len() > 3 {
        return Token::Word;
    }
    let mut prefix = [0; 3];
    for (lowercase, original) in prefix.iter_mut().zip(word.bytes()) {
        *lowercase = original.to_ascii_lowercase();
    }
    match &prefix {
        b"t\0\0" => Token::TimeSeparator,
        b"z\0\0" => Token::Zulu,
        b"am\0" => Token::Meridiem(0),
        b"pm\0" => Token::Meridiem(12),
        b"ut\0" | b"utc" | b"gmt" => Token::Zone(0),
        b"edt" => Token::Zone(-4),
        b"est" | b"cdt" => Token::Zone(-5),
        b"cst" | b"mdt" => Token::Zone(-6),
        b"mst" | b"pdt" => Token::Zone(-7),
        b"pst" => Token::Zone(-8),
        _ => Token::Word,
    }
}

struct Components<const N: usize> {
    slots: [i64; N],
    len: usize,
}

impl<const N: usize> Components<N> {
    fn push(&mut self, value: i64) -> Option<()> {
        *self.slots.get_mut(self.len)? = value;
        self.len += 1;
        Some(())
    }
}

#[derive(Default)]
struct TimeZoneOffset {
    sign: Option<i64>,
    hour: i64,
    minute: Option<i64>,
}

impl TimeZoneOffset {
    fn set_hours(&mut self, offset: i64) {
        self.set(if offset < 0 { -1 } else { 1 }, offset.abs(), Some(0));
    }

    fn set(&mut self, sign: i64, hour: i64, minute: Option<i64>) {
        *self = Self {
            sign: Some(sign),
            hour,
            minute,
        };
    }

    fn millis(self) -> Option<i64> {
        // V8 composes the offset using unsigned 32-bit arithmetic.
        let seconds = u32::try_from(self.hour)
            .ok()?
            .wrapping_mul(3_600)
            .wrapping_add(u32::try_from(self.minute.unwrap_or_default()).ok()? * 60);
        let seconds = i64::from(i32::try_from(seconds).ok()?);
        Some(self.sign? * seconds * 1_000)
    }
}

struct DateParts {
    date: Components<3>,
    time: Components<4>,
    month: Option<i64>,
    meridiem: Option<i64>,
    zone: TimeZoneOffset,
}

impl Default for DateParts {
    fn default() -> Self {
        Self {
            date: Components {
                slots: [1; 3],
                len: 0,
            },
            time: Components {
                slots: [0; 4],
                len: 0,
            },
            month: None,
            meridiem: None,
            zone: TimeZoneOffset::default(),
        }
    }
}

impl DateParts {
    fn expects_time(&self, value: i64) -> bool {
        match self.time.len {
            1 | 2 => value < 60,
            3 => value < 1_000,
            _ => false,
        }
    }

    fn millis(self, iso: bool) -> Option<i64> {
        if self.date.len == 0 {
            return None;
        }
        let [first, second, third] = self.date.slots;
        let (year, month, day) = match self.month {
            Some(month) if !(1..=31).contains(&first) => (first, month, second),
            Some(month) => (second, month, first),
            None if iso || !(1..=31).contains(&first) => (first, second, third),
            None => (third, first, second),
        };
        let year = if iso {
            year
        } else {
            match year {
                0..=49 => year + 2000,
                50..=99 => year + 1900,
                _ => year,
            }
        };
        if !(-1_000_000..=1_000_000).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
        {
            return None;
        }

        let [mut hour, minute, second, millisecond] = self.time.slots;
        if let Some(meridiem) = self.meridiem {
            if hour > 12 {
                return None;
            }
            hour = hour % 12 + meridiem;
        }
        if !(hour == 24 && minute == 0 && second == 0 && millisecond == 0)
            && (hour > 23 || minute > 59 || second > 59 || millisecond > 999)
        {
            return None;
        }
        let clock = ((hour * 60 + minute) * 60 + second) * 1_000 + millisecond;
        let nominal = civil_days(year, month, day) * 86_400_000 + clock;
        let millis = if self.zone.sign.is_some() {
            nominal - self.zone.millis()?
        } else {
            local_millis(nominal, year)?
        };
        (millis.abs() <= 8_640_000_000_000_000).then_some(millis)
    }
}

enum IsoPrefix {
    Complete,
    Legacy(Token),
}

fn parse_iso_prefix(tokens: &mut Scanner<'_>, parts: &mut DateParts) -> Option<IsoPrefix> {
    let year = if let Some(sign) = tokens.next.sign() {
        let sign_token = tokens.take();
        let Some(year) = tokens.fixed_number(6, 0, 999_999) else {
            return Some(IsoPrefix::Legacy(sign_token));
        };
        if sign < 0 && year == 0 {
            return Some(IsoPrefix::Legacy(sign_token));
        }
        sign * year
    } else if let Some(year) = tokens.fixed_number(4, 0, 9_999) {
        year
    } else {
        return Some(IsoPrefix::Legacy(tokens.take()));
    };
    parts.date.push(year)?;
    for maximum in [12, 31] {
        if !tokens.skip('-') {
            break;
        }
        let Some(value) = tokens.fixed_number(2, 1, maximum) else {
            return Some(IsoPrefix::Legacy(tokens.take()));
        };
        parts.date.push(value)?;
    }

    match tokens.next {
        Token::End => parts.zone.set_hours(0),
        Token::TimeSeparator => parse_iso_time(tokens, parts)?,
        _ => return Some(IsoPrefix::Legacy(tokens.take())),
    }
    Some(IsoPrefix::Complete)
}

fn parse_iso_time(tokens: &mut Scanner<'_>, parts: &mut DateParts) -> Option<()> {
    _ = tokens.take();
    let hour = tokens.fixed_number(2, 0, 24)?;
    let limit = if hour == 24 { 0 } else { 59 };
    parts.time.push(hour)?;
    tokens.skip(':').then_some(())?;
    parts.time.push(tokens.fixed_number(2, 0, limit)?)?;
    if tokens.skip(':') {
        parts.time.push(tokens.fixed_number(2, 0, limit)?)?;
        if tokens.skip('.') {
            let Token::Number(number, length) = tokens.take() else {
                return None;
            };
            if hour == 24 && number != 0 {
                return None;
            }
            parts.time.push(milliseconds(number, length))?;
        }
    }

    if tokens.next == Token::Zulu {
        _ = tokens.take();
        parts.zone.set_hours(0);
    } else if let Some(sign) = tokens.next.sign() {
        _ = tokens.take();
        let (hour, minute) = if let Some(hhmm) = tokens.fixed_number(4, 0, 9_999) {
            (hhmm / 100, hhmm % 100)
        } else {
            let hour = tokens.fixed_number(2, 0, 23)?;
            tokens.skip(':').then_some(())?;
            (hour, tokens.fixed_number(2, 0, 59)?)
        };
        if hour > 23 || minute > 59 {
            return None;
        }
        parts.zone.set(sign, hour, Some(minute));
    }
    (tokens.next == Token::End).then_some(())
}

fn parse_legacy(mut token: Token, tokens: &mut Scanner<'_>, parts: &mut DateParts) -> Option<()> {
    let mut saw_number = parts.date.len != 0;
    while token != Token::End {
        match token {
            Token::Number(value, _) => {
                saw_number = true;
                parse_legacy_number(value, tokens, parts)?;
            }
            Token::Month(month) => {
                parts.month = Some(month);
                _ = tokens.skip('-');
            }
            Token::Zone(hours) if saw_number => parts.zone.set_hours(hours),
            Token::Zulu if saw_number => parts.zone.set_hours(0),
            Token::Meridiem(offset) if parts.time.len != 0 => parts.meridiem = Some(offset),
            Token::Symbol('+' | '-')
                if parts.time.len != 0
                    || (parts.zone.sign.is_some()
                        && parts.zone.hour == 0
                        && parts.zone.minute == Some(0)) =>
            {
                saw_number = true;
                parse_legacy_zone(token.sign()?, tokens, &mut parts.zone)?;
            }
            Token::Word
            | Token::TimeSeparator
            | Token::Meridiem(_)
            | Token::Zone(_)
            | Token::Zulu => {
                if saw_number || matches!(tokens.next, Token::Number(..)) {
                    return None;
                }
            }
            Token::Symbol('+' | '-' | ')') if saw_number => return None,
            _ => {}
        }
        token = tokens.take();
    }
    Some(())
}

fn parse_legacy_number(value: i64, tokens: &mut Scanner<'_>, parts: &mut DateParts) -> Option<()> {
    if tokens.skip(':') {
        if tokens.skip(':') {
            if parts.time.len != 0 {
                return None;
            }
            parts.time.push(value)?;
            parts.time.push(0)?;
        } else {
            parts.time.push(value)?;
            _ = tokens.skip('.');
        }
    } else if tokens.skip('.') && parts.expects_time(value) {
        parts.time.push(value)?;
        let Token::Number(fraction, length) = tokens.take() else {
            return None;
        };
        _ = parts.time.push(milliseconds(fraction, length));
        parts.time.len = 4;
    } else if parts.zone.sign.is_some() && parts.zone.minute.is_none() && value < 60 {
        parts.zone.minute = Some(value);
    } else if parts.expects_time(value) {
        parts.time.push(value)?;
        parts.time.len = 4;
        if !matches!(tokens.next, Token::End | Token::Space | Token::Zulu)
            && tokens.next.sign().is_none()
        {
            return None;
        }
    } else {
        parts.date.push(value)?;
        _ = tokens.skip('-');
    }
    Some(())
}

fn parse_legacy_zone(sign: i64, tokens: &mut Scanner<'_>, zone: &mut TimeZoneOffset) -> Option<()> {
    let (value, length) = if let Token::Number(number, length) = tokens.next {
        _ = tokens.take();
        (number, length)
    } else {
        (0, 0)
    };
    if tokens.next == Token::Symbol(':') {
        zone.set(sign, value, None);
    } else {
        let (hour, minute) = match length {
            1 | 2 => (value, 0),
            3 | 4 => (value / 100, value % 100),
            _ => return None,
        };
        zone.set(sign, hour, Some(minute));
    }
    Some(())
}

fn milliseconds(value: i64, digits: usize) -> i64 {
    // Numerals retain nine significant digits, while the fractional width
    // includes leading zeros and is capped independently.
    const SCALES: [i64; 7] = [1, 10, 100, 1_000, 10_000, 100_000, 1_000_000];
    match digits {
        1 => value * 100,
        2 => value * 10,
        _ => value / SCALES.get(digits.clamp(3, 9) - 3).copied().unwrap_or(1),
    }
}

fn civil_days(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_in_era = adjusted_year - era * 400;
    let march_month = month + if month > 2 { -3 } else { 9 };
    let day_in_year = (153 * march_month + 2) / 5 + day - 1;
    let day_in_era = year_in_era * 365 + year_in_era / 4 - year_in_era / 100 + day_in_year;
    era * 146_097 + day_in_era - 719_468
}

fn local_millis(nominal: i64, year: i64) -> Option<i64> {
    const DAY_MILLIS: i64 = 86_400_000;
    let translate = if DateTime::from_timestamp_millis(nominal - DAY_MILLIS).is_some()
        && DateTime::from_timestamp_millis(nominal + DAY_MILLIS).is_some()
    {
        0
    } else {
        // Chrono's calendar ends inside TimeClip. A 400-year translation
        // preserves the local date and weekday in the same timezone era.
        let equivalent_year = if year < 0 { -400 } else { 2400 } + year.rem_euclid(400);
        (year - equivalent_year) / 400 * (146_097 * DAY_MILLIS)
    };
    let lookup = nominal - translate;
    let offset_at = |utc_millis| {
        let utc = DateTime::from_timestamp_millis(utc_millis)?.naive_utc();
        Some(i64::from(Local.offset_from_utc_datetime(&utc).local_minus_utc()) * 1_000)
    };
    let before = offset_at(lookup - DAY_MILLIS)?;
    let after = offset_at(lookup + DAY_MILLIS)?;
    // The offset before a transition takes precedence during a repeated
    // wall time. It also advances a skipped wall time by the gap.
    if before == after || offset_at(lookup - before)? == before {
        return Some(nominal - before);
    }
    if offset_at(lookup - after)? == after {
        return Some(nominal - after);
    }
    Some(nominal - before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_tokens_follow_node_across_iso_and_legacy_boundaries() {
        for (input, expected) in [
            ("2024-01-02 12:00 UTC", 1_704_196_800_000),
            ("2024-01-02 12:00 PST", 1_704_225_600_000),
            ("Jan 2 2024 12:34:56:789.5 Z", 1_704_198_896_789),
            ("-2024-01-02 GMT", 1_704_153_600_000),
            ("2024-01-02\0discarded text", 1_704_153_600_000),
        ] {
            assert_eq!(parse_date_millis(input), Some(expected), "{input:?}");
        }
        for input in [
            "999999999",
            "2024-01-02 +02:00",
            "2024-01-02T00:00:00Z ",
            "2024-01-02\u{2028}",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input:?}");
        }
    }

    #[test]
    fn legacy_overflow_seconds_follow_v8_day_and_time_composition() {
        for (input, expected) in [
            ("Jan 1 2024 12:34:60 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:61 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:99 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:100 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:060 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:059 GMT", "2024-01-01T12:34:59Z"),
            ("Jan 1 2024 12:34:60.5 GMT", "2024-01-01T12:34:05Z"),
            ("1 Jan 2024 12:34:61.25 UTC", "2024-01-01T12:34:25Z"),
            ("Mon, 1 Jan 2024 12:34:60 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60.001 GMT", "2024-01-01T12:34:01Z"),
            ("Jan 1 2024 12:34:60.0001 GMT", "2024-01-01T12:34:01Z"),
            (
                "Jan 1 2024 12:34:60.000000000000000005 GMT",
                "2024-01-01T12:34:05Z",
            ),
            ("Jan 1 2024 12:34:60. GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60.5.1 GMT", "2024-01-01T12:34:05.100Z"),
            ("Jan 1 2024 12:34:60 1 GMT", "2024-01-01T12:34:01Z"),
            ("Jan 1 2024 24:00:60 GMT", "2024-01-02T00:00:00Z"),
            ("Jan 1 2024 24:00:60.0000 GMT", "2024-01-02T00:00:00Z"),
            ("Jan 1 2024 12:34:60 EST", "2024-01-01T17:34:00Z"),
            ("Jan 1 2024 12:34:60", "2024-01-01T12:34:00"),
            ("1/1/2024 12:34:059 GMT", "2024-01-01T12:34:59Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in [
            "Jan 1 2024 12:34:60.60 GMT",
            "Jan 1 2024 12:34:99.123 GMT",
            "Jan 1 2024 12:34:60: GMT",
            "Jan 1 2024 24:00:60.0001 GMT",
            "Jan 1 2024 12:34:59. GMT",
            "Jan 1 2024 12:60:00 GMT",
            "1/1/2024 12:34:60 GMT",
            "2024/1/1 12:34:60.5 GMT",
            "2024-01-01 12:34:60 GMT",
            "2024-01-01T12:34:60Z",
            "2024T12:34:60Z",
            "2024-01T12:34:60Z",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn legacy_comments_preserve_time_token_boundaries() {
        for (input, expected) in [
            ("Jan 1 2024 12:34:60 (ignored", "2024-01-01T12:34:00"),
            ("Jan 1 2024 12:34:59 (ignored", "2024-01-01T12:34:59"),
            ("Jan 1 2024 12:34:60(comment) GMT", "2024-01-01T12:34:00Z"),
            (") Jan 1 2024 12:34:60 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT (a(b)c", "2024-01-01T12:34:00Z"),
            (
                "Jan 1 2024 12:34:59.5(comment) GMT",
                "2024-01-01T12:34:59.500Z",
            ),
            ("Jan(comment)1 2024 12:34:60 GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60(comment)1 GMT", "2024-01-01T12:34:01Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in [
            "Jan 1 2024 12:34:59(comment) GMT",
            "Jan 1 2024 12:34:60.5(comment) GMT",
            "Jan 1 2024 12:34(comment) GMT",
            "Jan 1 2024 12:34:59.(comment)5 GMT",
            "Ja(comment)n 1 2024 12:34:60 GMT",
            "Jan 1 2024 12:34:60 GMT )",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn legacy_offsets_accept_short_hours_and_unbounded_hhmm_components() {
        for (input, expected) in [
            ("Jan 1 2024 12:34:60 GMT+5", "2024-01-01T07:34:00Z"),
            ("Jan 1 2024 12:34:60 gmt+5", "2024-01-01T07:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT+05:30", "2024-01-01T07:04:00Z"),
            ("Jan 1 2024 12:34:60 +1", "2024-01-01T11:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT+24", "2023-12-31T12:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT+1260", "2023-12-31T23:34:00Z"),
            ("Jan 1 2024 12:34:60.5+05:30", "2024-01-01T07:04:05Z"),
            ("Jan 1 2024 GMT+5", "2023-12-31T19:00:00Z"),
            ("2024/1/1 12:34:59 -8", "2024-01-01T20:34:59Z"),
            ("Jan 1 2024 12:34:60 UTC+5", "2024-01-01T07:34:00Z"),
            ("Jan 1 2024 12:34:60 UT+5", "2024-01-01T07:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT+5:", "2024-01-01T07:34:00Z"),
            (
                "Jan 1 2024 12:34:60 GMT+000000005:0",
                "2024-01-01T07:34:00Z",
            ),
            ("Jan 1 2024 12:34:60 GMT+400000:0", "1978-05-15T20:34:00Z"),
            ("Jan 1 2024 12:34:60 GMT+596523:14", "1955-12-14T09:20:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in [
            "Jan 1 2024 12:34:60 GMT+1:99",
            "Jan 1 2024 12:34:60 +12345",
            "Jan 1 2024 12:34:60 GMT+596523:15",
            "Jan 1 2024 12:34:60 GMT+00005",
            "Jan 1 2024 12:34:60 +0500BOGUS",
            "2024-01-01T12:34:00+24:00",
            "2024-01-01T12:34:00+12:60",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn legacy_clock_fields_accept_padding_meridiems_and_utc_markers() {
        for (input, expected) in [
            ("Jan 1 2024 00012:00034:00059 GMT", "2024-01-01T12:34:59Z"),
            ("Jan 1 2024 00024:00000:60 GMT", "2024-01-02T00:00:00Z"),
            ("Jan 1 2024 12:34:60 PM GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60.5 PM -0500", "2024-01-01T17:34:05Z"),
            ("Jan 1 2024 12:34:60 AM", "2024-01-01T00:34:00"),
            ("Jan 1 2024 12:34:60.5 PM", "2024-01-01T12:34:05"),
            ("Jan 1 2024 0:34 AM GMT", "2024-01-01T00:34:00Z"),
            ("Jan 1 2024 0:34 PM GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:59.5 PM GMT", "2024-01-01T12:34:59.500Z"),
            ("Jan 1 2024 12:34:60.0 PM GMT", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60.00.001 GMT", "2024-01-01T12:34:00.001Z"),
            ("Jan 1 2024 12:34:60.5Z", "2024-01-01T12:34:05Z"),
            ("Jan 1 2024 12:34:60.5z", "2024-01-01T12:34:05Z"),
            ("Jan 1 2024 12:34:60 Z", "2024-01-01T12:34:00Z"),
            ("Jan 1 2024 12:34:60 z", "2024-01-01T12:34:00Z"),
            ("1/1/2024 0:34 PM GMT", "2024-01-01T12:34:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in [
            "Jan 1 2024 12:34:60.5PM GMT",
            "Jan 1 2024 24:00:60 PM GMT",
            "Jan 1 2024 13:34 PM GMT",
            "Jan 1 2024 12:34:60.5ZZ",
            "Jan 1 2024 12:34:60.5ZZZ",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn named_month_dates_choose_day_and_year_independently_of_token_order() {
        for date in [
            "Jan 1 2024",
            "Jan 2024 1",
            "1 Jan 2024",
            "2024 Jan 1",
            "1 2024 Jan",
            "2024 1 Jan",
        ] {
            for (suffix, expected) in [
                (" GMT", "2024-01-01T00:00:00Z"),
                (" 12:34:59 GMT", "2024-01-01T12:34:59Z"),
                (" 12:34:60.5 GMT", "2024-01-01T12:34:05Z"),
            ] {
                let input = format!("{date}{suffix}");
                assert_eq!(
                    parse_date_millis(&input),
                    parse_date_millis(expected),
                    "{input}"
                );
            }
        }
        for (input, expected) in [
            ("Jan 24 1 GMT", "2001-01-24T00:00:00Z"),
            ("0 Jan 1 GMT", "2000-01-01T00:00:00Z"),
            ("Feb 2024 30 GMT", "2024-03-01T00:00:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
    }

    #[test]
    fn incomplete_iso_dates_accept_time_components() {
        for input in ["2024T12:00Z", "2024-01T12:00Z"] {
            assert_eq!(parse_date_millis(input), Some(1_704_110_400_000), "{input}");
        }
    }

    #[test]
    fn legacy_end_of_day_times_advance_to_the_next_midnight() {
        for (input, expected) in [
            ("Jan 1 2024 24:00 GMT", "2024-01-02T00:00:00Z"),
            ("31 Dec 2024 24:00:00 UTC", "2025-01-01T00:00:00Z"),
            ("Jan 1 2024 24:00:00.0001 GMT", "2024-01-02T00:00:00Z"),
            ("2024/1/1 24:00", "2024-01-02T00:00:00"),
            ("1/1/2024 24:00:00.000 -0500", "2024-01-02T05:00:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in [
            "Jan 1 2024 24:01 GMT",
            "Jan 1 2024 24:00:01 GMT",
            "Jan 1 2024 24:00:00.001 GMT",
            "Jan 1 2024 25:00 GMT",
            "Jan 1 2024 24:00 PM",
        ] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn legacy_month_tokens_use_their_three_letter_prefix() {
        for (month, token) in [
            "Januaryish",
            "Febuary",
            "Marble",
            "Aprilfoo",
            "Maybe",
            "Juniper",
            "Julyish",
            "Augustus",
            "Sept",
            "Octoberish",
            "Novemberish",
            "Decemberish",
        ]
        .into_iter()
        .enumerate()
        {
            let input = format!("{token} 1 2024 GMT");
            let expected = format!("2024-{:02}-01T00:00:00Z", month + 1);
            assert_eq!(
                parse_date_millis(&input),
                parse_date_millis(&expected),
                "{input}"
            );
        }
        for token in ["Ju", "Jax", "Month"] {
            assert_eq!(parse_date_millis(&format!("{token} 1 2024 GMT")), None);
        }
    }

    #[test]
    fn slash_separated_expiry_timestamps_honor_offsets() {
        for (input, expected) in [
            ("2024/01/02 12:34 GMT+0530", "2024-01-02T07:04:00Z"),
            ("01/02/2024 12:34:56 EST", "2024-01-02T17:34:56Z"),
            ("2024/1/2 12:34:56.789 UTC", "2024-01-02T12:34:56.789Z"),
            ("1/2/2024 12:34 -0800", "2024-01-02T20:34:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        assert_eq!(parse_date_millis("1/2/2024 12:34 BOGUS"), None);
    }

    #[test]
    fn numeric_legacy_dates_use_local_midnight() {
        const CHILD: &str = "ALIBI_NUMERIC_DATE_TZ_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "utils::datetime::parse::tests::numeric_legacy_dates_use_local_midnight",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env("TZ", "America/New_York")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        for (input, expected) in [
            ("0", "2000-01-01T05:00:00Z"),
            ("1", "2001-01-01T05:00:00Z"),
            ("12", "2001-12-01T05:00:00Z"),
            ("32", "2032-01-01T05:00:00Z"),
            ("99", "1999-01-01T05:00:00Z"),
            ("10000", "+010000-01-01T05:00:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        assert_eq!(
            parse_date_millis("1000"),
            parse_date_millis("1000-01-01T00:00:00Z")
        );
    }

    #[test]
    fn legacy_dates_roll_over_days_within_the_javascript_range() {
        for (input, expected) in [
            ("2024/02/30", "2024-03-01T00:00:00"),
            ("02/30/2024", "2024-03-01T00:00:00"),
            ("2/31/2024", "2024-03-02T00:00:00"),
            ("Feb 30 2024 GMT", "2024-03-01T00:00:00Z"),
            ("30 Feb 2024 12:34 GMT", "2024-03-01T12:34:00Z"),
            ("2024/02/30 12:00:00", "2024-03-01T12:00:00"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        for input in ["2024/02/32", "2024/00/01", "2024/02/00"] {
            assert_eq!(parse_date_millis(input), None, "{input}");
        }
    }

    #[test]
    fn legacy_datetime_seconds_are_optional() {
        for (input, expected) in [
            ("Jan 1 2024 12:34 GMT", "2024-01-01T12:34:00Z"),
            ("1 Jan 2024 12:34 EST", "2024-01-01T17:34:00Z"),
            ("Jan 1 2024 12:34", "2024-01-01T12:34:00"),
            ("2024/1/1 12:34", "2024-01-01T12:34:00"),
            ("1/1/2024 12:34", "2024-01-01T12:34:00"),
            ("Jan 1 2024 1:34 PM", "2024-01-01T13:34:00"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
    }

    #[test]
    fn legacy_datetime_years_use_javascript_century_pivot() {
        for (input, expected) in [
            ("Jan 1 49 12:00:00 GMT", "2049-01-01T12:00:00Z"),
            ("Jan 1 99 12:00:00 GMT", "1999-01-01T12:00:00Z"),
            ("Jan 1 00 GMT", "2000-01-01T00:00:00Z"),
            ("0049-01-01 12:00:00Z", "2049-01-01T12:00:00Z"),
            ("0049-01-01T12:00:00Z", "0049-01-01T12:00:00Z"),
            ("Jan 1 49 12:00:00", "2049-01-01T12:00:00"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
    }

    #[test]
    fn date_only_bounds_honor_explicit_timezone_tokens() {
        for (input, expected) in [
            ("01 Jan 2024 GMT", "2024-01-01T00:00:00Z"),
            ("Jan 1 2024 UTC", "2024-01-01T00:00:00Z"),
            ("January 1 2024 EST", "2024-01-01T05:00:00Z"),
            ("2024/1/1 GMT+0530", "2023-12-31T18:30:00Z"),
        ] {
            assert_eq!(
                parse_date_millis(input),
                parse_date_millis(expected),
                "{input}"
            );
        }
        assert_eq!(parse_date_millis("Jan 1 2024 BOGUS"), None);
    }

    #[test]
    fn legacy_dates_accept_full_weekday_tokens() {
        let expected = parse_date_millis("2024-01-01T12:00:00Z");
        for weekday in [
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
            "mOnDaY",
        ] {
            assert_eq!(
                parse_date_millis(&format!("{weekday}, 01 Jan 2024 12:00:00 GMT")),
                expected,
                "{weekday}"
            );
        }
        assert_eq!(parse_date_millis("Monday01 Jan 2024 12:00:00 GMT"), None);
        assert_eq!(parse_date_millis("Mon01 Jan 2024 12:00:00 GMT"), None);
    }
}
