"""Unicode steganography, zero-width, variation selector, control char, and homoglyph guard."""

from __future__ import annotations

import re
import unicodedata

from .models import Severity, ThreatFinding

_EXTRA_INVISIBLE_CODEPOINTS = frozenset({0x034F, 0x115F, 0x1160, 0x180E, 0x2800, 0x3164, 0xFFA0})
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SUPP_VS_RE = re.compile(r"[\U000e0100-\U000e01ef]")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")

_BMP_EMOJI_EXTRA = frozenset(
    {
        0x00A9,
        0x00AE,
        0x203C,
        0x2049,
        0x20E3,
        0x2122,
        0x2139,
        0x24C2,
        0x2934,
        0x2935,
        0x3030,
        0x303D,
        0x3297,
        0x3299,
    }
)

_CONFUSABLES: dict[int, str] = str.maketrans(
    {
        "а": "a",
        "А": "A",
        "В": "B",
        "е": "e",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "о": "o",
        "О": "O",
        "р": "p",
        "Р": "P",
        "с": "c",
        "С": "C",
        "Т": "T",
        "х": "x",
        "Х": "X",
        "у": "y",
        "У": "Y",
        "Ү": "Y",
        "ү": "y",
        "і": "i",
        "І": "I",
        "ј": "j",
        "Ј": "J",
        "ѕ": "s",
        "Ѕ": "S",
        "ԁ": "d",
        "ԛ": "q",
        "һ": "h",
        "Һ": "H",
        "ӏ": "l",
        "Ӏ": "I",
        "ѵ": "v",
        "Ѵ": "V",
        "ı": "i",
        "ɡ": "g",
        "ｗ": "w",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)


def _is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2190 <= cp <= 0x21FF
        or 0x25A0 <= cp <= 0x25FF
        or cp in _BMP_EMOJI_EXTRA
    )


def _decode_unicode_tags(segment: str) -> str:
    chars: list[str] = []
    for ch in segment:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def normalize_for_detection(text: str) -> str:
    """Normalize NFKC fullwidth forms, combining marks, and Cyrillic/Greek homoglyphs."""
    if not text:
        return ""
    if text.isascii():
        return text
    nfkc = unicodedata.normalize("NFKC", text)
    nfd = unicodedata.normalize("NFD", nfkc)
    stripped_marks = "".join(ch for ch in nfd if unicodedata.category(ch) not in {"Mn", "Me"})
    return stripped_marks.translate(_CONFUSABLES)


def _is_disallowed_invisible(ch: str) -> bool:
    cp = ord(ch)
    if 0x20 <= cp < 0x7F or ch in "\t\n\r":
        return False
    if cp in _EXTRA_INVISIBLE_CODEPOINTS or 0xFE00 <= cp <= 0xFE0F:
        return True
    return unicodedata.category(ch) in {"Cf", "Cc"}


def _strip_disallowed_invisibles(text: str) -> tuple[str, int]:
    if text.isascii():
        if not _ASCII_CTRL_RE.search(text):
            return text, 0
        cleaned, removed = _ASCII_CTRL_RE.subn("", text)
        return cleaned, removed
    out: list[str] = []
    removed = 0
    n = len(text)
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0x20 <= cp < 0x7F or ch in "\t\n\r":
            out.append(ch)
            continue
        if _is_disallowed_invisible(ch):
            if ch in {"\ufe0f", "\ufe0e"}:
                prev_ch = text[idx - 1] if idx > 0 else ""
                next_ch = text[idx + 1] if idx + 1 < n else ""
                if prev_ch and (
                    _is_emoji_base(prev_ch)
                    or (ch == "\ufe0f" and prev_ch in "#*0123456789" and next_ch == "\u20e3")
                ):
                    out.append(ch)
                    continue
            elif ch == "\u200d":
                if 0 < idx < n - 1 and _is_emoji_base(text[idx + 1]):
                    prev_ch = text[idx - 1]
                    if _is_emoji_base(prev_ch) or (
                        prev_ch in {"\ufe0f", "\ufe0e"}
                        and idx >= 2
                        and _is_emoji_base(text[idx - 2])
                    ):
                        out.append(ch)
                        continue
            removed += 1
            continue
        out.append(ch)
    if removed == 0:
        return text, 0
    return "".join(out), removed


def strip_invisible_unicode(text: str) -> tuple[str, int, list[ThreatFinding]]:
    """Strip hidden Unicode, variation selectors, ANSI escapes, and C0 control chars."""
    if not text:
        return "", 0, []

    findings: list[ThreatFinding] = []
    stripped_count = 0

    tag_matches = list(_UNICODE_TAG_RE.finditer(text))
    if tag_matches:
        decoded_parts = []
        for match in tag_matches:
            stripped_count += len(match.group(0))
            decoded = _decode_unicode_tags(match.group(0))
            if decoded:
                decoded_parts.append(decoded)
        text = _UNICODE_TAG_RE.sub("", text)
        decoded_preview = " | ".join(decoded_parts)[:180]
        findings.append(
            ThreatFinding(
                category="unicode_tag_smuggling",
                severity=Severity.CRITICAL,
                description="Detected and stripped Unicode Tag characters (invisible ASCII smuggling).",
                excerpt=decoded_preview or f"{len(tag_matches)} tag sequence(s)",
                location="unicode",
            )
        )

    ansi_matches = _ANSI_ESC_RE.findall(text)
    if ansi_matches:
        stripped_count += sum(len(m) for m in ansi_matches)
        text = _ANSI_ESC_RE.sub("", text)

    supp_matches = _SUPP_VS_RE.findall(text)
    if supp_matches:
        stripped_count += len(supp_matches)
        text = _SUPP_VS_RE.sub("", text)

    text, inv_removed = _strip_disallowed_invisibles(text)
    if inv_removed or ansi_matches or supp_matches:
        inv_total = inv_removed + len(supp_matches) + len(ansi_matches)
        stripped_count += inv_removed
        severity = Severity.HIGH if inv_total >= 4 else Severity.MEDIUM
        findings.append(
            ThreatFinding(
                category="zero_width_or_control_characters",
                severity=severity,
                description=f"Stripped {inv_total} invisible Unicode, variation-selector, or control characters.",
                excerpt=f"count={inv_total}",
                location="unicode",
            )
        )

    return text, stripped_count, findings
