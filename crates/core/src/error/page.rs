//! Built-in error page rendering and redirects.

use serde::Deserialize;

/// Styling for the built-in authentication error page.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ErrorPageStyle {
    pub colors: ErrorPageColors,
    pub size: ErrorPageSize,
    pub font: ErrorPageFont,
    pub disable_title_border: bool,
    pub disable_corner_decorations: bool,
    pub disable_background_grid: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ErrorPageColors {
    pub background: Option<String>,
    pub foreground: Option<String>,
    pub primary: Option<String>,
    pub primary_foreground: Option<String>,
    pub muted_foreground: Option<String>,
    pub border: Option<String>,
    pub destructive: Option<String>,
    pub title_border: Option<String>,
    pub title_color: Option<String>,
    pub grid_color: Option<String>,
    pub card_background: Option<String>,
    pub corner_border: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ErrorPageSize {
    pub radius_sm: Option<String>,
    /// Accepted by the TypeScript configuration. The current page uses `radius_sm`.
    pub radius_md: Option<String>,
    /// Accepted by the TypeScript configuration. The current page uses `radius_sm`.
    pub radius_lg: Option<String>,
    pub text_sm: Option<String>,
    pub text_2xl: Option<String>,
    pub text_4xl: Option<String>,
    pub text_6xl: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ErrorPageFont {
    pub default_family: Option<String>,
    pub mono_family: Option<String>,
}

fn safe_error_code(input: &str) -> &str {
    if !input.is_empty()
        && input
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '\'')
    {
        input
    } else {
        "UNKNOWN"
    }
}

fn is_preserved_entity(input: &str) -> bool {
    input.starts_with("amp;")
        || input.starts_with("lt;")
        || input.starts_with("gt;")
        || input.starts_with("quot;")
        || input.starts_with("#39;")
        || input
            .strip_prefix("#x")
            .and_then(|rest| rest.split_once(';'))
            .is_some_and(|(hex, _)| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
        || input
            .strip_prefix('#')
            .and_then(|rest| rest.split_once(';'))
            .is_some_and(|(digits, _)| {
                !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
            })
}

fn sanitize_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());

    for (idx, ch) in input.char_indices() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '&' => {
                let rest = input.get(idx + ch.len_utf8()..).unwrap_or_default();
                if is_preserved_entity(rest) {
                    out.push('&');
                } else {
                    out.push_str("&amp;");
                }
            }
            _ => out.push(ch),
        }
    }

    out
}

fn default_error_description(code: &str) -> String {
    format!(
        "We encountered an unexpected error. Please try again or return to the home page. If you're a developer, you can find <a href='https://better-auth.com/docs/reference/errors/{code}' target='_blank' rel=\"noopener noreferrer\" style='color: var(--foreground); text-decoration: underline;'>more information about the error</a>."
    )
}

/// Build the HTML error page returned by `GET /error`.
///
/// Matches the current TS better-auth error page renderer.
#[must_use]
pub fn error_page_html(error_code: &str) -> String {
    error_page_html_with_description(error_code, None)
}

/// Build the HTML error page returned by `GET /error`, optionally
/// overriding the default description text.
pub fn error_page_html_with_description(
    error_code: &str,
    error_description: Option<&str>,
) -> String {
    render_error_page(error_code, error_description, &ErrorPageStyle::default())
}

fn style_value<'a>(value: &'a Option<String>, fallback: &'a str) -> &'a str {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
}

fn render_error_page(
    error_code: &str,
    error_description: Option<&str>,
    style: &ErrorPageStyle,
) -> String {
    let safe_code = safe_error_code(error_code);
    let description =
        error_description.map_or_else(|| default_error_description(safe_code), sanitize_html);
    let ask_ai_query = format!("What%20does%20the%20error%20code%20{safe_code}%20mean%3F");
    let colors = &style.colors;
    let size = &style.size;
    let background = style_value(&colors.background, "var(--background)");
    let grid = if style.disable_background_grid {
        String::new()
    } else {
        format!(
            include_str!("page-grid.html"),
            grid_color = style_value(&colors.grid_color, "var(--border)"),
            background = background,
        )
    };
    let corners = if style.disable_corner_decorations {
        String::new()
    } else {
        format!(include_str!("page-corners.html"), corner_spacing = "  ")
    };
    let title_border = if style.disable_title_border {
        "transparent"
    } else {
        style_value(&colors.title_border, "var(--destructive)")
    };

    format!(
        include_str!("page.html"),
        safe_code = safe_code,
        description = description,
        ask_ai_query = ask_ai_query,
        background = background,
        grid = grid,
        corners = corners,
        title_border = title_border,
        default_font = style_value(
            &style.font.default_family,
            "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
        ),
        mono_font = style_value(&style.font.mono_family, "var(--font-geist-mono)"),
        text_sm = style_value(&size.text_sm, "0.875rem"),
        text_2xl = style_value(&size.text_2xl, "1.5rem"),
        text_4xl = style_value(&size.text_4xl, "2.25rem"),
        text_6xl = style_value(&size.text_6xl, "3rem"),
        radius = style_value(&size.radius_sm, "0.625rem"),
        primary_light = style_value(&colors.primary, "black"),
        primary_dark = style_value(&colors.primary, "white"),
        primary_foreground_light = style_value(&colors.primary_foreground, "white"),
        primary_foreground_dark = style_value(&colors.primary_foreground, "black"),
        background_light = style_value(&colors.background, "white"),
        background_dark = style_value(&colors.background, "oklch(0.15 0 0)"),
        foreground_light = style_value(&colors.foreground, "oklch(0.271 0 0)"),
        foreground_dark = style_value(&colors.foreground, "oklch(0.98 0 0)"),
        border_light = style_value(&colors.border, "oklch(0.89 0 0)"),
        border_dark = style_value(&colors.border, "oklch(0.27 0 0)"),
        destructive_light = style_value(&colors.destructive, "oklch(0.55 0.15 25.723)"),
        destructive_dark = style_value(&colors.destructive, "oklch(0.65 0.15 25.723)"),
        muted_foreground_light = style_value(&colors.muted_foreground, "oklch(0.545 0 0)"),
        muted_foreground_dark = style_value(&colors.muted_foreground, "oklch(0.65 0 0)"),
        corner_border_light = style_value(&colors.corner_border, "#404040"),
        corner_border_dark = style_value(&colors.corner_border, "#a0a0a0"),
        card_background = style_value(&colors.card_background, "var(--background)"),
        title_color = style_value(&colors.title_color, "var(--foreground)"),
    )
}

/// Build the production error redirect with sanitized code and encoded description.
#[must_use]
pub fn error_page_redirect_location(error_code: &str, error_description: Option<&str>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    _ = query.append_pair("error", safe_error_code(error_code));
    if let Some(description) = error_description.filter(|value| !value.is_empty()) {
        _ = query.append_pair("error_description", description);
    }
    format!("/?{}", query.finish())
}

/// Produce the configured error response from independently selected error parameters.
///
/// # Errors
/// Returns an ordinary failure for an invalid configured redirect destination.
pub fn error_page_response(
    config: &crate::AuthConfig,
    error_code: &str,
    error_description: Option<&str>,
) -> crate::AuthResult<crate::AuthResponse> {
    use crate::AuthResponse;
    if let Some(target) = config
        .api_error_url
        .as_deref()
        .filter(|target| !target.is_empty())
    {
        let error = [("error", safe_error_code(error_code))];
        let description = error_description
            .filter(|value| !value.is_empty())
            .map(|value| ("error_description", value));
        let location =
            crate::utils::url::append_query_params(target, error.into_iter().chain(description))?;
        return Ok(AuthResponse::new(302).with_header("location", location));
    }
    if !config.render_error_page && config.error_page_style.is_none() {
        return Ok(AuthResponse::new(302).with_header(
            "location",
            error_page_redirect_location(error_code, error_description),
        ));
    }
    let html = config.error_page_style.as_ref().map_or_else(
        || error_page_html_with_description(error_code, error_description),
        |style| render_error_page(error_code, error_description, style),
    );
    Ok(AuthResponse::html(200, html).with_header("content-type", "text/html"))
}
