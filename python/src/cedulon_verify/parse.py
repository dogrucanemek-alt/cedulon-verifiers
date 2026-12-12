"""Reading a presented file as JSON.

Python's json module refuses an integer longer than the interpreter's
integer-string limit (4300 digits by default, sys.get_int_max_str_digits).
A file the drafts admit can hold a longer one, in a member the verifier does
not read. Its binary64 value is infinite, so it is read as an infinite float,
as a JSON parser that produces binary64 values reads it.

The json module also accepts NaN, Infinity and -Infinity, which are not JSON.
They are refused here.
"""

from __future__ import annotations

import json


def _integer(token: str) -> int | float:
    try:
        return int(token)
    except ValueError:
        return float(token)


def _constant(token: str) -> object:
    raise ValueError(f"{token} is not JSON")


def loads(text: str | bytes) -> object:
    """Parse a presented file. A text this cannot parse is refused."""
    return json.loads(text, parse_int=_integer, parse_constant=_constant)
