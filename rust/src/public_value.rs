//! A configured public value is a PUBLIC KEY PEM or canonical padded base64 of SPKI DER
//! (draft-dogru-cedulon-pq-hybrid-01). When the PEM body is more than one line, every line
//! but the last is 64 characters and the last is at most 64; a single body line may be
//! longer; an empty body line is refused. Lines may end in CRLF, and the final newline is
//! optional. The text is at most 4096 bytes, checked before any decode. A JSON number is
//! the binary64 value of its token.

use base64ct::{Base64, Encoding};

const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const END: &str = "-----END PUBLIC KEY-----";
const TEXT_MAX: usize = 4096;

fn canonical_base64(text: &str) -> Option<Vec<u8>> {
    let der = Base64::decode_vec(text).ok()?;
    (Base64::encode_string(&der) == text).then_some(der)
}

/// The SPKI DER a public value carries.
pub fn spki_der(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > TEXT_MAX {
        return None;
    }
    if !text.starts_with("-----BEGIN ") {
        return canonical_base64(text);
    }
    let normalized = text.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    if lines.len() < 3 || lines[0] != BEGIN || lines[lines.len() - 1] != END {
        return None;
    }
    let body = &lines[1..lines.len() - 1];
    if body.iter().any(|l| l.is_empty()) {
        return None;
    }
    if body.len() > 1
        && (body[..body.len() - 1].iter().any(|l| l.len() != 64) || body[body.len() - 1].len() > 64)
    {
        return None;
    }
    canonical_base64(&body.concat())
}

/// Whether a JSON number token has the binary64 value of a decoded integer. A non-finite value is refused.
pub fn same_number(token: &str, decoded: i64) -> bool {
    token
        .parse::<f64>()
        .is_ok_and(|f| f.is_finite() && f == decoded as f64)
}
