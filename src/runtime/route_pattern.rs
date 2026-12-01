use super::endpoint_registry::EndpointRegistry;
use super::{AuthError, AuthPlugin, AuthResult, AuthSchema, OpenApiRegistry};
use alibi_core::plugin::{RouteParams, RouteSyntax};
use alibi_core::utils::json::{JsObject, JsString, JsValue, array_index};
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::collections::{HashMap, hash_map::Entry};
use std::sync::LazyLock;

const UNNAMED: &str = "__rou3_unnamed_";
const ESCAPED_NAME: &str = "__rou3_esc_";
const ROUTE_ESCAPE: char = '\u{fffd}';
const REGEX_ESCAPE: char = '\u{fffe}';

static ROUTE_ESCAPES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\([:(){}])").expect("route escape expression"));
static PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":([A-Za-z0-9_-]+)(?:\(([^)]*)\))?").expect("parameter expression")
});
static MODIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(.*:[A-Za-z0-9_-]+(?:\([^)]*\))?)([?+*])$").expect("route modifier expression")
});

type CompiledRoutes = HashMap<RouteSyntax, HashMap<String, Vec<Pattern>>>;

pub(super) struct RoutePatterns(Result<CompiledRoutes, String>);

impl RoutePatterns {
    pub(super) fn compile<S: AuthSchema>(
        plugins: &[Box<dyn AuthPlugin<S>>],
        openapi: &OpenApiRegistry,
        endpoints: &EndpointRegistry,
    ) -> Self {
        Self((|| {
            let mut compiled = CompiledRoutes::new();
            let mut insert = |path: &str, syntax| {
                if let Entry::Vacant(entry) =
                    compiled.entry(syntax).or_default().entry(path.to_owned())
                {
                    let variants = compile(entry.key(), syntax)?;
                    _ = entry.insert(variants);
                }
                Ok::<_, String>(())
            };
            for (owner, route) in &endpoints.http {
                let plugin = owner.plugin(plugins);
                let name = plugin.map_or("core", |plugin| plugin.name());
                if openapi.is_server_only(name, route) {
                    continue;
                }
                let syntax = plugin.map_or(RouteSyntax::Native, |plugin| plugin.route_syntax());
                insert(&route.path, syntax)?;
                if let Some(path) = &route.context_path {
                    insert(path, syntax)?;
                }
            }
            for plugin in plugins {
                for path in plugin.http_middleware_paths() {
                    insert(path, plugin.route_syntax())?;
                }
            }
            Ok(compiled)
        })())
    }

    pub(super) fn validate_http(&self) -> AuthResult<()> {
        self.compiled().map(|_| ())
    }

    pub(super) fn best(
        &self,
        pattern: &str,
        syntax: RouteSyntax,
        path: &[&str],
    ) -> AuthResult<Option<RouteMatch>> {
        let mut best: Option<RouteMatch> = None;
        for variant in self.variants(pattern, syntax)?.iter() {
            if let Some(candidate) = variant.matches(path)
                && best.as_ref().is_none_or(|old| candidate.order > old.order)
            {
                best = Some(candidate);
            }
        }
        Ok(best)
    }

    pub(super) fn all(
        &self,
        pattern: &str,
        syntax: RouteSyntax,
        path: &[&str],
    ) -> AuthResult<Vec<RouteMatch>> {
        Ok(self
            .variants(pattern, syntax)?
            .iter()
            .filter_map(|variant| variant.matches(path))
            .collect())
    }

    fn variants(&self, pattern: &str, syntax: RouteSyntax) -> AuthResult<Cow<'_, [Pattern]>> {
        if let Some(compiled) = self
            .compiled()?
            .get(&syntax)
            .and_then(|routes| routes.get(pattern))
        {
            Ok(Cow::Borrowed(compiled))
        } else {
            compile(pattern, syntax)
                .map(Cow::Owned)
                .map_err(AuthError::config)
        }
    }
    fn compiled(&self) -> AuthResult<&CompiledRoutes> {
        self.0
            .as_ref()
            .map_err(|error| AuthError::config(error.clone()))
    }
}

fn compile(pattern: &str, syntax: RouteSyntax) -> Result<Vec<Pattern>, String> {
    let mut variants = Vec::new();
    if !pattern.is_empty() {
        expand_groups(pattern, syntax, &mut variants)
            .map_err(|error| format!("Invalid auth route pattern {pattern:?}: {error}"))?;
    }
    Ok(variants)
}

pub(super) fn segments(path: &str) -> Vec<&str> {
    let path = path.strip_prefix('/').unwrap_or(path).trim_end_matches('/');
    if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    }
}

struct Group<'a> {
    before: &'a str,
    body: &'a str,
    after: &'a str,
    modifier: Option<char>,
}

fn first_group(pattern: &str, syntax: RouteSyntax) -> Option<Group<'_>> {
    let mut open = None;
    let mut depth = 0_usize;
    let mut chars = pattern.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '\\' => {
                _ = chars.next();
            }
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '{' if depth == 0 && open.is_none() => open = Some(index),
            '}' if depth == 0 => {
                let Some(start) = open.take() else { continue };
                let before = pattern.get(..start)?;
                let body = pattern.get(start + 1..index)?;
                let mut after = pattern.get(index + 1..)?;
                let modifier = after
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '?' | '+' | '*'));
                // Alibi has historically accepted whole Axum-style parameter segments.
                if syntax == RouteSyntax::Native
                    && modifier.is_none()
                    && (before.is_empty() || before.ends_with('/'))
                    && (after.is_empty() || after.starts_with('/'))
                    && is_name(body.strip_prefix('*').unwrap_or(body))
                {
                    continue;
                }
                if let Some(c) = modifier {
                    after = after.strip_prefix(c)?;
                }
                return Some(Group {
                    before,
                    body,
                    after,
                    modifier,
                });
            }
            _ => {}
        }
    }
    None
}

fn expand_groups(
    pattern: &str,
    syntax: RouteSyntax,
    variants: &mut Vec<Pattern>,
) -> Result<(), String> {
    if let Some(Group {
        before,
        body,
        after,
        modifier,
    }) = first_group(pattern, syntax)
    {
        match modifier {
            None => expand_groups(&format!("{before}{body}{after}"), syntax, variants),
            Some('?') => {
                expand_groups(&format!("{before}{body}{after}"), syntax, variants)?;
                expand_groups(&format!("{before}{after}"), syntax, variants)
            }
            Some(repeat) if !body.contains('/') => expand_groups(
                &format!("{before}(?:{body}){repeat}{after}"),
                syntax,
                variants,
            ),
            _ => Err("unsupported group repetition across segments".into()),
        }
    } else {
        let encoded = ROUTE_ESCAPES.replace_all(pattern, |captures: &Captures<'_>| {
            let key = match captures.get(1).map(|capture| capture.as_str()) {
                Some(":") => 'A',
                Some("(") => 'B',
                Some(")") => 'C',
                Some("{") => 'D',
                _ => 'E',
            };
            format!("{ROUTE_ESCAPE}{key}")
        });
        expand_modifiers(&segments(&encoded), variants)
    }
}

fn expand_modifiers(parts: &[&str], variants: &mut Vec<Pattern>) -> Result<(), String> {
    for (index, part) in parts.iter().enumerate() {
        let Some(captures) = MODIFIER.captures(part) else {
            continue;
        };
        let (Some(stem), Some(modifier)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        let stem = stem.as_str();
        let modifier = modifier.as_str();
        let repeated;
        let mut expanded = parts.to_vec();
        let Some(segment) = expanded.get_mut(index) else {
            continue;
        };
        if modifier == "?" {
            *segment = stem;
        } else {
            let name = PARAMETER
                .captures(stem)
                .and_then(|captures| captures.get(1))
                .map_or("_", |capture| capture.as_str());
            repeated = format!("**:{name}");
            *segment = &repeated;
        }
        expand_modifiers(&expanded, variants)?;
        if modifier != "+" {
            expanded.remove(index);
            expand_modifiers(&expanded, variants)?;
        }
        return Ok(());
    }
    variants.push(Pattern::new(parts)?);
    Ok(())
}

#[derive(Clone)]
struct Pattern {
    parts: Vec<Segment>,
    order: RouteOrder,
}

#[derive(Clone)]
enum Segment {
    Literal(String),
    Parameter(String),
    Star(String),
    CatchAll { name: String, optional: bool },
    Regex(regress::Regex),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    CatchAll,
    Parameter,
    Literal,
    End,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RouteOrder {
    edges: Vec<Edge>,
    weight: usize,
}

pub(super) struct RouteMatch {
    pub(super) order: RouteOrder,
    pub(super) params: RouteParams,
}

impl Pattern {
    fn new(parts: &[&str]) -> Result<Self, String> {
        let mut compiled = Vec::new();
        let mut edges = Vec::new();
        let mut weight = 0;
        let mut unnamed = 0;
        for part in parts {
            let segment = Segment::new(part, &mut unnamed)?;
            edges.push(match segment {
                Segment::Literal(_) => Edge::Literal,
                Segment::CatchAll { .. } => Edge::CatchAll,
                _ => Edge::Parameter,
            });
            weight += usize::from(matches!(segment, Segment::Regex(_)));
            let end = matches!(segment, Segment::CatchAll { .. });
            compiled.push(segment);
            if end {
                break;
            }
        }
        weight += usize::from(matches!(
            compiled.last(),
            Some(
                Segment::Parameter(_)
                    | Segment::Regex(_)
                    | Segment::CatchAll {
                        optional: false,
                        ..
                    }
            )
        ));
        edges.push(Edge::End);
        Ok(Self {
            parts: compiled,
            order: RouteOrder { edges, weight },
        })
    }

    fn matches(&self, path: &[&str]) -> Option<RouteMatch> {
        let mut path = path.iter().copied();
        let mut params = JsObject::new();
        for (index, segment) in self.parts.iter().enumerate() {
            if let Segment::CatchAll { name, optional } = segment {
                if !optional && path.len() == 0 {
                    return None;
                }
                _ = params.insert(
                    name.as_str().into(),
                    JsValue::String(path.collect::<Vec<_>>().join("/").into()),
                );
                return Some(self.matched(params));
            }
            let Some(value) = path.next() else {
                if let Segment::Star(name) = segment
                    && index + 1 == self.parts.len()
                {
                    _ = params.insert(name.as_str().into(), JsValue::Undefined);
                    break;
                }
                return None;
            };
            match segment {
                Segment::Literal(literal) if literal != value => return None,
                Segment::Parameter(name) | Segment::Star(name) => {
                    _ = params.insert(name.as_str().into(), JsValue::String(value.into()));
                }
                Segment::Regex(expression) => {
                    let input: Vec<_> = value.encode_utf16().collect();
                    let matched = expression.find_from_ucs2(&input, 0).next()?;
                    for (name, range) in matched.named_groups() {
                        let name = decode_name(name);
                        let value = range
                            .and_then(|range| input.get(range))
                            .map_or(JsValue::Undefined, |capture| {
                                JsValue::String(JsString::from_code_units(capture))
                            });
                        _ = params.insert(name.into(), value);
                    }
                }
                _ => {}
            }
        }
        (path.len() == 0).then(|| self.matched(params))
    }

    fn matched(&self, mut params: JsObject) -> RouteMatch {
        // Integer indices enumerate first, followed by ordinary keys in
        // first assignment order, including overwritten or undefined values.
        params.sort_by(|first, _, second, _| {
            let index = |name: &JsString| name.as_str().and_then(array_index).unwrap_or(u32::MAX);
            index(first).cmp(&index(second))
        });
        RouteMatch {
            order: self.order.clone(),
            params: RouteParams(params),
        }
    }
}

impl Segment {
    fn new(part: &str, unnamed: &mut usize) -> Result<Self, String> {
        if part.starts_with("**") {
            let name = part
                .split(':')
                .nth(1)
                .filter(|name| !name.is_empty())
                .unwrap_or("_");
            return Ok(Self::CatchAll {
                name: name.into(),
                optional: part == "**",
            });
        }
        if let Some(name) = part
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix('}'))
        {
            if let Some(name) = name.strip_prefix('*').filter(|name| is_name(name)) {
                return Ok(Self::CatchAll {
                    name: name.into(),
                    optional: false,
                });
            }
            if is_name(name) {
                return Ok(Self::Parameter(name.into()));
            }
        }
        if let Some(name) = part.strip_prefix(':').filter(|name| is_name(name)) {
            return Ok(Self::Parameter(name.into()));
        }
        if part == "*" {
            let name = unnamed.to_string();
            *unnamed += 1;
            return Ok(Self::Star(name));
        }
        if part.contains([':', '(']) || has_wildcard(part) {
            return segment_regex(part, unnamed).map(Self::Regex);
        }
        match part {
            r"\*" => Ok(Self::Literal("*".into())),
            r"\*\*" => Ok(Self::Literal("**".into())),
            _ => Ok(Self::Literal(decode_escapes(part, false))),
        }
    }
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn has_wildcard(part: &str) -> bool {
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            _ = chars.next();
        } else if c == '*' {
            return true;
        }
    }
    false
}

fn segment_regex(part: &str, unnamed: &mut usize) -> Result<regress::Regex, String> {
    let mut protected = String::new();
    let mut depth = 0_usize;
    let mut chars = part.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '.' if depth == 0 => protected.push('\\'),
            '\\' if depth == 0 => {
                if let Some(&next) = chars.peek()
                    && !matches!(next, ':' | '(' | '*' | '\\')
                {
                    protected.push(REGEX_ESCAPE);
                    protected.push(next);
                    _ = chars.next();
                    continue;
                }
            }
            _ => {}
        }
        protected.push(c);
    }

    let with_stars = replace_stars(&protected, unnamed);
    let with_parameters = PARAMETER.replace_all(&with_stars, |captures: &Captures<'_>| {
        let name = captures.get(1).map_or("", |capture| capture.as_str());
        let constraint = captures
            .get(2)
            .map(|capture| capture.as_str())
            .filter(|s| !s.is_empty());
        format!(
            "(?<{}>{})",
            encode_name(name),
            constraint.unwrap_or("[^/]+")
        )
    });
    let mut expression = String::new();
    let mut chars = with_parameters.chars().peekable();
    while let Some(c) = chars.next() {
        expression.push(c);
        if c == '(' && !chars.peek().is_some_and(|c| matches!(c, '?' | '<')) {
            expression.push_str(&format!("?<{UNNAMED}{unnamed}>"));
            *unnamed += 1;
        }
    }
    let expression = format!("^{}$", decode_escapes(&expression, true));
    regress::Regex::from_unicode(
        expression.encode_utf16().map(u32::from),
        regress::Flags::default(),
    )
    .map_err(|error| error.to_string())
}

fn replace_stars(segment: &str, unnamed: &mut usize) -> String {
    let mut out = String::new();
    let mut chars = segment.chars();
    let mut depth = 0_usize;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push(c);
                out.extend(chars.next());
                continue;
            }
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '*' if depth == 0 => {
                out.push_str(&format!("(?<{UNNAMED}{unnamed}>[^/]*)"));
                *unnamed += 1;
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

fn decode_escapes(pattern: &str, expression: bool) -> String {
    let mut result = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = match (c, chars.peek()) {
            (ROUTE_ESCAPE, Some('A')) => ':',
            (ROUTE_ESCAPE, Some('B')) => '(',
            (ROUTE_ESCAPE, Some('C')) => ')',
            (ROUTE_ESCAPE, Some('D')) => '{',
            (ROUTE_ESCAPE, Some('E')) => '}',
            (REGEX_ESCAPE, Some(&next)) if expression => next,
            _ => {
                result.push(c);
                continue;
            }
        };
        _ = chars.next();
        if expression && ".+*?^$\x7b\x7d()|[]\\".contains(escaped) {
            result.push('\\');
        }
        result.push(escaped);
    }
    result
}

fn encode_name(name: &str) -> Cow<'_, str> {
    let mut bytes = name.bytes();
    let first = bytes.next();
    if !name.starts_with("__rou3_")
        && !name.contains('-')
        && (first.is_some_and(|byte| byte.is_ascii_alphabetic())
            || (first == Some(b'_') && !bytes.next().is_some_and(|byte| byte.is_ascii_digit())))
    {
        return Cow::Borrowed(name);
    }
    let mut escaped = ESCAPED_NAME.to_owned();
    for c in name.chars() {
        match c {
            '_' => escaped.push_str("__"),
            '-' => escaped.push_str("_h"),
            _ => escaped.push(c),
        }
    }
    Cow::Owned(escaped)
}

fn decode_name(name: &str) -> String {
    if let Some(name) = name.strip_prefix(UNNAMED) {
        return name.to_owned();
    }
    let Some(name) = name.strip_prefix(ESCAPED_NAME) else {
        return name.to_owned();
    };
    let mut decoded = String::new();
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '_' {
            if chars.next_if_eq(&'_').is_some() {
                decoded.push('_');
                continue;
            }
            if chars.next_if_eq(&'h').is_some() {
                decoded.push('-');
                continue;
            }
        }
        decoded.push(c);
    }
    decoded
}
