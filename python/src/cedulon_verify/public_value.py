"""A configured public value: a PUBLIC KEY PEM or canonical padded base64 of SPKI DER
(draft-dogru-cedulon-pq-hybrid-01). When the PEM body is more than one line, every line
but the last is 64 characters and the last is at most 64; a single body line may be longer;
an empty body line is refused. Lines may end in CRLF, and the final newline is optional.
The text is at most 4096 characters, checked before any decode."""

import base64
import binascii
import math

BEGIN = "-----BEGIN PUBLIC KEY-----"
END = "-----END PUBLIC KEY-----"
TEXT_MAX = 4096

# The canonical SPKI envelopes: Ed25519 is 44 octets, ML-DSA-87 is 2614 (pq-hybrid-01).
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
MLDSA87_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")


def canonical_spki(der: bytes, kind: str) -> bool:
    if kind == "ed25519":
        return len(der) == 44 and der.startswith(ED25519_PREFIX)
    return len(der) == 2614 and der.startswith(MLDSA87_PREFIX)


def _canonical_base64(text: str) -> bytes:
    try:
        der = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not canonical base64") from exc
    if base64.b64encode(der).decode("ascii") != text:
        raise ValueError("not canonical base64")
    return der


def spki_der(text: object) -> bytes:
    """The SPKI DER a public value carries, or ValueError."""
    if not isinstance(text, str) or text == "":
        raise ValueError("not text")
    if len(text) > TEXT_MAX:
        raise ValueError("public value too long")
    if not text.startswith("-----BEGIN "):
        return _canonical_base64(text)
    lines = text.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    if len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END:
        raise ValueError("not a PUBLIC KEY PEM")
    body = lines[1:-1]
    if any(line == "" for line in body):
        raise ValueError("empty PEM line")
    if len(body) > 1 and (any(len(line) != 64 for line in body[:-1]) or len(body[-1]) > 64):
        raise ValueError("PEM line width")
    return _canonical_base64("".join(body))


def same_number(presented: object, decoded: int) -> bool:
    """A JSON number equals a decoded integer when its binary64 value does (RFC 8785, pq-hybrid-01).
    A bool is not a number, and a non-finite value is refused."""
    if isinstance(presented, bool) or not isinstance(presented, (int, float)):
        return False
    try:
        value = float(presented)
    except OverflowError:
        return False
    return math.isfinite(value) and value == float(decoded)
