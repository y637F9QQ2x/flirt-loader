"""The core's deliberate exceptions."""

from __future__ import annotations

import pytest

from flirt_loader.core.errors import EncodeError, FlirtError, ParseError


def test_parse_error_locations():
    plain = ParseError("bad")
    assert (str(plain), plain.message, plain.offset, plain.line) == ("bad", "bad", None, None)
    at_offset = ParseError("truncated", offset=0x1F)
    assert str(at_offset) == "offset 0x1f: truncated" and at_offset.offset == 0x1F
    on_line = ParseError("no name", line=3, offset=9)  # a line number wins over an offset
    assert str(on_line) == "line 3: no name" and on_line.message == "no name"


def test_hierarchy():
    assert issubclass(ParseError, FlirtError) and issubclass(ParseError, ValueError)
    assert issubclass(EncodeError, FlirtError) and issubclass(EncodeError, ValueError)
    assert not issubclass(EncodeError, ParseError)
    with pytest.raises(FlirtError):
        raise ParseError("x")
    with pytest.raises(ValueError):
        raise EncodeError("y")
