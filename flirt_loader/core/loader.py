"""Loading a signature file of either format into a ready-to-use matcher."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional, Union

from .arch import arch_name
from .constants import Feature
from .errors import ParseError
from .matcher import Matcher
from .pat_parser import MAX_COLLECTED_ERRORS, PatternEntry, parse_pat
from .sig_model import SigFile
from .sig_parser import SigLimits, is_sig, parse_sig

__all__ = ["SignatureSet", "load_signatures", "decode_text", "MAX_REPORTED_LINE_ERRORS"]

#: Rejected ``.pat`` lines listed individually in the warnings.
MAX_REPORTED_LINE_ERRORS = 20

BytesLike = Union[bytes, bytearray, memoryview]


@dataclass
class SignatureSet:
    """A parsed signature file and its compiled matcher."""

    source: str
    kind: str  # "sig" or "pat"
    library_name: str
    matcher: Matcher
    module_count: int
    arch_id: Optional[int] = None  # None for .pat files (they carry no processor)
    sig: Optional[SigFile] = None
    patterns: Optional[List[PatternEntry]] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def arch(self) -> str:
        return "any" if self.arch_id is None else arch_name(self.arch_id)

    @property
    def startup(self) -> bool:
        """True for a startup signature file (meant for the program entry point only)."""
        sig = self.sig
        return bool(sig is not None and sig.header is not None and sig.header.features & Feature.STARTUP)

    @property
    def header_module_count(self) -> Optional[int]:
        """Module count the ``.sig`` header announces (``None`` for ``.pat`` files)."""
        sig = self.sig
        if sig is None or sig.header is None:
            return None
        return sig.header.module_count if sig.version >= 6 else sig.header.short_module_count

    @property
    def needed_length(self) -> int:
        """Bytes from a function start needed to verify every module."""
        return self.matcher.needed_length

    @property
    def display_name(self) -> str:
        if self.library_name and self.library_name != self.source:
            return f"{self.library_name} ({self.source})" if self.source else self.library_name
        return self.source or self.library_name or "signatures"


def decode_text(data: BytesLike) -> str:
    """UTF-8 (BOM stripped) if valid, otherwise Latin-1."""
    raw = bytes(data)
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def load_signatures(
    data: BytesLike,
    *,
    source: str = "",
    limits: Optional[SigLimits] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> SignatureSet:
    """Detect the format by content (``IDASGN`` magic or text) and parse it.

    ``.sig`` files are parsed completely or rejected.  ``.pat`` files are
    parsed leniently: malformed lines are skipped and reported in
    ``warnings``; the file is rejected only if no line is valid.  A file
    too large to hold in memory raises :class:`ParseError` as well.
    ``should_cancel()`` is polled while parsing and compiling; when it
    returns true, :class:`~.errors.Cancelled` is raised.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"signature data must be bytes, not {type(data).__name__}")
    try:
        return _load(bytes(data), source, limits, should_cancel)
    except MemoryError:
        raise ParseError("the signature file is too large to load") from None


def _load(
    raw: bytes, source: str, limits: Optional[SigLimits], should_cancel: Optional[Callable[[], bool]] = None
) -> SignatureSet:
    """Parse ``raw`` and compile its matcher (see :func:`load_signatures`)."""
    if is_sig(raw):
        sig = parse_sig(raw, limits=limits, should_cancel=should_cancel)
        matcher = Matcher(sig, should_cancel=should_cancel)
        warnings: List[str] = []
        header = sig.header
        assert header is not None
        if sig.version >= 6 and header.module_count != matcher.module_count:
            warnings.append(
                f"header announces {header.module_count} modules but the tree holds {matcher.module_count}"
            )
        if matcher.module_count == 0:
            warnings.append("the signature file contains no modules")
        if sig.trailing_bytes:
            warnings.append(
                f"{sig.trailing_bytes} byte(s) after the end of the signature tree were ignored; the file may use "
                "a layout this reader does not know, so some modules may be missing or wrong"
            )
        return SignatureSet(
            source=source,
            kind="sig",
            library_name=sig.library_name,
            matcher=matcher,
            module_count=matcher.module_count,
            arch_id=sig.arch_id,
            sig=sig,
            warnings=warnings,
        )
    if b"\x00" in raw:
        raise ParseError("neither a FLIRT .sig file (no IDASGN magic) nor a text .pat file")
    errors: List[str] = []
    entries = parse_pat(decode_text(raw), strict=False, errors=errors, should_cancel=should_cancel)
    if not entries and errors:
        raise ParseError(f"no valid pattern line ({len(errors)} rejected, first: {errors[0]})")
    warnings = []
    if errors:
        count = f"at least {len(errors)}" if len(errors) >= MAX_COLLECTED_ERRORS else str(len(errors))
        warnings.append(f"skipped {count} malformed pattern line(s)")
        warnings.extend(errors[:MAX_REPORTED_LINE_ERRORS])
    if not entries:
        warnings.append("the pattern file contains no patterns")
    matcher = Matcher(entries, should_cancel=should_cancel)
    return SignatureSet(
        source=source,
        kind="pat",
        library_name="",
        matcher=matcher,
        module_count=len(entries),
        patterns=entries,
        warnings=warnings,
    )
