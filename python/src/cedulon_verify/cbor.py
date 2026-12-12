"""Deterministic CBOR decoding for the Cedulon COSE profile.

Rules (draft-dogru-cedulon-core, "COSE Profile" and "The presented form"):
definite lengths, shortest integer form, map keys in bytewise lexicographic
order of their encoded form, no duplicate keys, and only null, bool,
integers, UTF-8 text, byte strings, arrays and maps. Integers outside
-(2^53-1)..2^53-1 are refused as too large. Decoder floors: 65536 octets of
input, 16 levels of nesting below the outermost item, 4096 elements in an
array or pairs in a map, 16384 octets in one string.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

MAX_INPUT = 65536
MAX_DEPTH = 16
MAX_ITEMS = 4096
MAX_STRING = 16384
MAX_SAFE = 2**53 - 1


class Refusal(Exception):
    """A named refusal. `name` is the refusal of the draft's Appendix B."""

    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


@dataclass(frozen=True)
class CborMap:
    """A decoded map, keeping its pairs in encoded order."""

    pairs: tuple

    def get(self, key, default=None):
        for k, v in self.pairs:
            if type(k) is type(key) and k == key:
                return v
        return default

    def has(self, key) -> bool:
        return any(type(k) is type(key) and k == key for k, _ in self.pairs)


Value = Union[None, bool, int, str, bytes, list, CborMap]


def decode(data: bytes) -> Value:
    """Decode exactly one deterministic CBOR item; refuse anything else by name."""
    if len(data) > MAX_INPUT:
        raise Refusal("cbor-too-large")
    value, end = _item(data, 0, 0)
    if end != len(data):
        raise Refusal("cbor-trailing")
    return value


def _need(data: bytes, pos: int, n: int) -> None:
    if pos + n > len(data):
        raise Refusal("cbor-eof")


def _argument(data: bytes, pos: int, info: int) -> tuple[int, int]:
    """Read the argument of a head; refuse a non-shortest or indefinite form."""
    if info < 24:
        return info, pos
    if info in (28, 29, 30, 31):
        raise Refusal("cbor-indefinite")
    width = {24: 1, 25: 2, 26: 4, 27: 8}[info]
    _need(data, pos, width)
    value = int.from_bytes(data[pos : pos + width], "big")
    floor = {24: 24, 25: 0x100, 26: 0x10000, 27: 0x100000000}[info]
    if value < floor:
        raise Refusal("cbor-non-deterministic")
    return value, pos + width


def _item(data: bytes, pos: int, depth: int) -> tuple[Value, int]:
    if depth > MAX_DEPTH:
        raise Refusal("cbor-too-deep")
    _need(data, pos, 1)
    head = data[pos]
    major, info = head >> 5, head & 0x1F
    pos += 1
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        if info == 31:
            raise Refusal("cbor-indefinite")
        if info in (28, 29, 30):
            raise Refusal("cbor-indefinite")
        raise Refusal("cbor-unsupported")
    if major == 6:
        raise Refusal("cbor-unsupported")
    arg, pos = _argument(data, pos, info)
    if major == 0:
        if arg > MAX_SAFE:
            raise Refusal("cbor-too-large")
        return arg, pos
    if major == 1:
        # -1 - arg must be at least -(2^53-1), so arg is at most 2^53-2.
        if arg >= MAX_SAFE:
            raise Refusal("cbor-too-large")
        return -1 - arg, pos
    if major in (2, 3):
        if arg > MAX_STRING:
            raise Refusal("cbor-too-large")
        _need(data, pos, arg)
        raw = bytes(data[pos : pos + arg])
        pos += arg
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8", errors="strict"), pos
        except UnicodeDecodeError:
            raise Refusal("cbor-invalid-text") from None
    if major == 4:
        if arg > MAX_ITEMS:
            raise Refusal("cbor-too-large")
        out = []
        for _ in range(arg):
            value, pos = _item(data, pos, depth + 1)
            out.append(value)
        return out, pos
    # major == 5: a map
    if arg > MAX_ITEMS:
        raise Refusal("cbor-too-large")
    pairs = []
    previous_key = None
    for _ in range(arg):
        key_start = pos
        key, pos = _item(data, pos, depth + 1)
        encoded_key = bytes(data[key_start:pos])
        if previous_key is not None:
            if encoded_key == previous_key:
                raise Refusal("cbor-duplicate-key")
            if encoded_key < previous_key:
                raise Refusal("cbor-non-deterministic")
        previous_key = encoded_key
        value, pos = _item(data, pos, depth + 1)
        pairs.append((key, value))
    return CborMap(tuple(pairs)), pos


def encode(value: Value) -> bytes:
    """Deterministic encoding of the types this profile uses (for Sig_structure)."""
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(encode(v) for v in value)
    if isinstance(value, CborMap):
        items = sorted((encode(k), encode(v)) for k, v in value.pairs)
        return _head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(f"not a profile type: {type(value).__name__}")


def _head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | info]) + arg.to_bytes(width, "big")
    raise ValueError("argument too wide")
