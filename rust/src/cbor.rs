//! Deterministic CBOR, read and written by the rules of the drafts' Appendix B.

const MAX_INPUT: usize = 65536;
const MAX_DEPTH: usize = 16;
const MAX_ITEMS: u64 = 4096;
const MAX_STRING: u64 = 16384;
const MAX_SAFE: u64 = (1 << 53) - 1;

/// A decoded CBOR item of the profile's types. A map keeps its encoded order.
#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    /// The value under an integer label, if this is a map holding it.
    pub fn get_int(&self, label: i64) -> Option<&Cbor> {
        self.get(&Cbor::Int(label))
    }

    /// The value under a key, if this is a map holding it.
    pub fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// A named refusal of the drafts' Appendix B.
pub type Refusal = &'static str;

/// Reads exactly one deterministic CBOR item.
pub fn decode(data: &[u8]) -> Result<Cbor, Refusal> {
    if data.len() > MAX_INPUT {
        return Err("cbor-too-large");
    }
    let (v, end) = item(data, 0, 0)?;
    if end != data.len() {
        return Err("cbor-trailing");
    }
    Ok(v)
}

fn argument(data: &[u8], pos: usize, info: u8) -> Result<(u64, usize), Refusal> {
    if info < 24 {
        return Ok((info as u64, pos));
    }
    if info >= 28 {
        return Err("cbor-indefinite");
    }
    let width = match info {
        24 => 1,
        25 => 2,
        26 => 4,
        _ => 8,
    };
    if pos + width > data.len() {
        return Err("cbor-eof");
    }
    let v = data[pos..pos + width]
        .iter()
        .fold(0u64, |acc, b| acc << 8 | *b as u64);
    let floor = match info {
        24 => 24,
        25 => 0x100,
        26 => 0x10000,
        _ => 0x1_0000_0000,
    };
    if v < floor {
        return Err("cbor-non-deterministic");
    }
    Ok((v, pos + width))
}

fn item(data: &[u8], pos: usize, depth: usize) -> Result<(Cbor, usize), Refusal> {
    if depth > MAX_DEPTH {
        return Err("cbor-too-deep");
    }
    if pos >= data.len() {
        return Err("cbor-eof");
    }
    let head = data[pos];
    let (major, info) = (head >> 5, head & 0x1f);
    let pos = pos + 1;
    match major {
        7 => {
            return match info {
                20 => Ok((Cbor::Bool(false), pos)),
                21 => Ok((Cbor::Bool(true), pos)),
                22 => Ok((Cbor::Null, pos)),
                // A float, any other simple value, a reserved value or a break is not in the profile.
                _ => Err("cbor-unsupported"),
            };
        }
        6 => return Err("cbor-unsupported"),
        _ => {}
    }
    let (arg, mut pos) = argument(data, pos, info)?;
    match major {
        0 => {
            if arg > MAX_SAFE {
                return Err("cbor-too-large");
            }
            Ok((Cbor::Int(arg as i64), pos))
        }
        1 => {
            // -1 - arg must be at least -(2^53-1), so arg is at most 2^53-2.
            if arg >= MAX_SAFE {
                return Err("cbor-too-large");
            }
            Ok((Cbor::Int(-1 - arg as i64), pos))
        }
        2 | 3 => {
            if arg > MAX_STRING {
                return Err("cbor-too-large");
            }
            let n = arg as usize;
            if pos + n > data.len() {
                return Err("cbor-eof");
            }
            let raw = data[pos..pos + n].to_vec();
            pos += n;
            if major == 2 {
                return Ok((Cbor::Bytes(raw), pos));
            }
            match String::from_utf8(raw) {
                Ok(s) => Ok((Cbor::Text(s), pos)),
                Err(_) => Err("cbor-invalid-text"),
            }
        }
        4 => {
            if arg > MAX_ITEMS {
                return Err("cbor-too-large");
            }
            let mut out = Vec::with_capacity(arg as usize);
            for _ in 0..arg {
                let (v, next) = item(data, pos, depth + 1)?;
                pos = next;
                out.push(v);
            }
            Ok((Cbor::Array(out), pos))
        }
        _ => {
            // major 5: a map, keys in strictly increasing encoded order
            if arg > MAX_ITEMS {
                return Err("cbor-too-large");
            }
            let mut out = Vec::with_capacity(arg as usize);
            let mut previous: Option<&[u8]> = None;
            for _ in 0..arg {
                let start = pos;
                let (k, next) = item(data, pos, depth + 1)?;
                pos = next;
                let encoded = &data[start..pos];
                if let Some(prev) = previous {
                    match encoded.cmp(prev) {
                        std::cmp::Ordering::Equal => return Err("cbor-duplicate-key"),
                        std::cmp::Ordering::Less => return Err("cbor-non-deterministic"),
                        std::cmp::Ordering::Greater => {}
                    }
                }
                previous = Some(encoded);
                let (v, next) = item(data, pos, depth + 1)?;
                pos = next;
                out.push((k, v));
            }
            Ok((Cbor::Map(out), pos))
        }
    }
}

/// The deterministic encoding of an item without maps (Sig_structure and the pair label).
/// A map is not part of either shape, so it has no encoding here.
pub fn encode(v: &Cbor) -> Option<Vec<u8>> {
    Some(match v {
        Cbor::Null => vec![0xf6],
        Cbor::Bool(true) => vec![0xf5],
        Cbor::Bool(false) => vec![0xf4],
        Cbor::Int(x) if *x >= 0 => head(0, *x as u64),
        Cbor::Int(x) => head(1, (-1 - *x) as u64),
        Cbor::Bytes(b) => [head(2, b.len() as u64), b.clone()].concat(),
        Cbor::Text(s) => [head(3, s.len() as u64), s.as_bytes().to_vec()].concat(),
        Cbor::Array(items) => {
            let mut out = head(4, items.len() as u64);
            for e in items {
                out.extend(encode(e)?);
            }
            out
        }
        Cbor::Map(_) => return None,
    })
}

fn head(major: u8, arg: u64) -> Vec<u8> {
    let m = major << 5;
    if arg < 24 {
        vec![m | arg as u8]
    } else if arg < 1 << 8 {
        vec![m | 24, arg as u8]
    } else if arg < 1 << 16 {
        [vec![m | 25], (arg as u16).to_be_bytes().to_vec()].concat()
    } else if arg < 1 << 32 {
        [vec![m | 26], (arg as u32).to_be_bytes().to_vec()].concat()
    } else {
        [vec![m | 27], arg.to_be_bytes().to_vec()].concat()
    }
}
