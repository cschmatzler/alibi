pub(super) enum JsonDiagnosis {
    Unexpected,
    At(&'static str),
    DepthLimit,
    Unsupported,
}

pub(super) struct ParseFailure {
    pub(super) position: usize,
    pub(super) legacy: &'static str,
    pub(super) diagnosis: JsonDiagnosis,
}

impl ParseFailure {
    pub(super) fn javascript(&self, input: &str) -> Option<String> {
        let prefix = input.get(..self.position)?;
        let position = prefix.encode_utf16().count();
        let message = match self.diagnosis {
            JsonDiagnosis::At(message) => message,
            JsonDiagnosis::Unexpected => match input.as_bytes().get(self.position) {
                None => return Some("Unexpected end of JSON input".into()),
                Some(b'-' | b'0'..=b'9') => "Unexpected number in JSON",
                Some(b'"') => "Unexpected string in JSON",
                Some(_) => return unexpected_token(input, position),
            },
            JsonDiagnosis::DepthLimit | JsonDiagnosis::Unsupported => return None,
        };
        let (mut line, mut column, mut after_cr) = (1, 1, false);
        for unit in prefix.encode_utf16() {
            match unit {
                13 => {
                    line += 1;
                    column = 1;
                }
                10 if !after_cr => {
                    line += 1;
                    column = 1;
                }
                10 => (),
                _ => column += 1,
            }
            after_cr = unit == 13;
        }
        Some(format!(
            "{message} at position {position} (line {line} column {column})"
        ))
    }
}

fn unexpected_token(input: &str, position: usize) -> Option<String> {
    if matches!(input, "undefined" | "NaN" | "Infinity" | "[object Object]") {
        return Some(format!("\"{input}\" is not valid JSON"));
    }
    let units: Vec<_> = input.encode_utf16().collect();
    let token = String::from_utf16_lossy(units.get(position..=position)?);
    let context = 10;
    let length = units.len();
    let (begin, end, before, after) = if length <= context * 2 {
        (0, length, "", "")
    } else if position < context {
        (0, position + context, "", "...")
    } else if position < length - context {
        (position - context, position + context, "...", "...")
    } else {
        (position - context, length, "...", "")
    };
    let snippet = String::from_utf16_lossy(units.get(begin..end)?);
    Some(format!(
        "Unexpected token '{token}', {before}\"{snippet}\"{after} is not valid JSON"
    ))
}
