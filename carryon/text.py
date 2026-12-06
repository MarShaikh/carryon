"""Text for report lines."""

_CONTROL = {c: f"\\x{c:02x}" for c in (*range(0x20), 0x7F)}


def printable(value: object) -> str:
    """Escape control characters and lone surrogates, so a name cannot write report lines."""
    text = value if isinstance(value, str) else repr(value)
    return text.translate(_CONTROL).encode("utf-8", "backslashreplace").decode("utf-8")


def counted(count: int, noun: str, plural: str | None = None) -> str:
    """'1 Session', '2 Sessions'."""
    return f"{count} {noun if count == 1 else (plural or noun + 's')}"
