"""HTML hidden DOM, CSS class/inline stealth text, comment, and title sanitizer."""

from __future__ import annotations

import colorsys
import math
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from .injection_rules import scan_injection_patterns
from .models import SanitizeReport, Severity, ThreatFinding
from .unicode_guard import strip_invisible_unicode

_NOISE_TAGS = ("script", "style", "noscript", "template", "svg")
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "td",
        "th",
        "tr",
        "ul",
    }
)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_HTML_COMMENT_RE = re.compile(r"<!--|-->")
_IMPORTANT_RE = re.compile(r"!important", re.IGNORECASE)
_STYLE_RULE_RE = re.compile(r"([^{};]+)\{([^{}]+)\}")
_INTERACTIVE_PSEUDO_RE = re.compile(r":(?:hover|focus|active|target|checked|disabled)\b", re.IGNORECASE)
_FONT_SIZE_RE = re.compile(
    r"(?:^|;)\s*font-size\s*:\s*(\+?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)\s*(px|pt|em|rem|%|vw|vh|vmin|vmax|ch|ex)?\s*(?:;|$)",
    re.IGNORECASE,
)
_OFFSCREEN_RE = re.compile(
    r"(?:left|right|top|bottom|text-indent|margin-left|margin-right|margin-top)\s*:\s*-\d{3,}(?:px|em|rem|vw|vh|%)|"
    r"clip\s*:\s*rect\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)|"
    r"clip-path\s*:\s*(?:inset\(\s*(?:[5-9]\d|100)%|"
    r"circle\(\s*0+(?:\.0+)?(?:px|%|em|rem)?(?:\s+at\b[^)]*)?\s*\)|"
    r"ellipse\(\s*(?:0+(?:\.0+)?(?:px|%)?\s+|[^)]*\s+0+(?:\.0+)?(?:px|%)?)\s*\)|"
    r"polygon\(\s*0(?:px|%)?\s+0(?:px|%)?)",
    re.IGNORECASE,
)
_OPACITY_RE = re.compile(r"(?:^|;)\s*opacity\s*:\s*([0-9]*\.?[0-9]+%?)\s*(?:;|$)", re.IGNORECASE)
_SCALE_ZERO_RE = re.compile(
    r"transform\s*:\s*[^;]*(?:"
    r"scale[xy]?\(\s*(?:0+(?:\.0+)?\s*(?:,\s*[^)]*)?|[^,)]+,\s*0+(?:\.0+)?\s*)\)|"
    r"scale3d\(\s*(?:0+(?:\.0+)?\s*,[^)]*|[^,]+,\s*0+(?:\.0+)?\s*,[^)]*|[^,]+,[^,]+,\s*0+(?:\.0+)?\s*)\))",
    re.IGNORECASE,
)
_ZERO_BOX_RE = re.compile(
    r"(?:^|;)\s*(?:(?:max-)?height|(?:max-)?width)\s*:\s*0+(?:\.0+)?(?:px|em|rem|%|vw|vh)?\s*(?:;|$)",
    re.I,
)
_OVERFLOW_HIDDEN_RE = re.compile(r"(?:^|;)\s*overflow(?:-[xy])?\s*:\s*(?:hidden|clip)\s*(?:;|$)", re.I)
_PLAIN_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+")

_CONDITIONAL_AT_RULE_RE = re.compile(
    r"@(?:media|supports|(?:-[a-z]+-)?keyframes|container|document|page|starting-style)\b",
    re.IGNORECASE,
)
_STATEMENT_AT_RULE_RE = re.compile(
    r"@(?:charset|import|namespace|layer)\b",
    re.IGNORECASE,
)
_SELECTOR_FUNC_RE = re.compile(r":(is|where|matches)\(", re.IGNORECASE)
_BG_IMAGE_FUNC_RE = re.compile(r"(?:gradient|url)\s*\(", re.IGNORECASE)

_NAMED_RGB: dict[str, tuple[int, int, int]] = {
    "white": (255, 255, 255),
    "black": (0, 0, 0),
    "snow": (255, 250, 250),
    "ivory": (255, 255, 240),
}


def _clean_css(raw_css: str) -> str:
    no_comments = _CSS_COMMENT_RE.sub("", raw_css)
    return _IMPORTANT_RE.sub("", no_comments).strip()


def _strip_conditional_at_rules(css_text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(css_text)
    while pos < n:
        match = _CONDITIONAL_AT_RULE_RE.search(css_text, pos)
        if not match:
            out.append(css_text[pos:])
            break
        out.append(css_text[pos : match.start()])
        cursor = match.end()
        quote: str | None = None
        while cursor < n:
            ch = css_text[cursor]
            if quote:
                if ch == "\\" and cursor + 1 < n:
                    cursor += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in {"'", '"'}:
                quote = ch
            elif ch == ";":
                cursor += 1
                break
            elif ch == "{":
                depth = 1
                cursor += 1
                while cursor < n and depth > 0:
                    inner = css_text[cursor]
                    if quote:
                        if inner == "\\" and cursor + 1 < n:
                            cursor += 2
                            continue
                        if inner == quote:
                            quote = None
                    elif inner in {"'", '"'}:
                        quote = inner
                    elif inner == "{":
                        depth += 1
                    elif inner == "}":
                        depth -= 1
                    cursor += 1
                break
            cursor += 1
        pos = cursor
    return "".join(out)


def _split_top_level_commas(selector_group: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    quote: str | None = None
    idx = 0
    n = len(selector_group)
    while idx < n:
        ch = selector_group[idx]
        if quote:
            buf.append(ch)
            if ch == "\\" and idx + 1 < n:
                idx += 1
                buf.append(selector_group[idx])
            elif ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
        elif ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
        elif ch == "[":
            bracket_depth += 1
            buf.append(ch)
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            buf.append(ch)
        elif ch == "," and paren_depth == 0 and bracket_depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        idx += 1
    if buf:
        parts.append("".join(buf))
    return parts


def _strip_statement_at_rules(css_text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(css_text)
    while pos < n:
        match = _STATEMENT_AT_RULE_RE.search(css_text, pos)
        if not match:
            out.append(css_text[pos:])
            break
        out.append(css_text[pos : match.start()])
        cursor = match.end()
        quote: str | None = None
        paren_depth = 0
        stripped = False
        while cursor < n:
            ch = css_text[cursor]
            if quote:
                if ch == "\\" and cursor + 1 < n:
                    cursor += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in {"'", '"'}:
                quote = ch
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif ch == ";" and paren_depth == 0:
                cursor += 1
                stripped = True
                break
            elif ch == "{" and paren_depth == 0:
                break
            cursor += 1
        if not stripped:
            out.append(css_text[match.start() : cursor])
        pos = cursor
    return "".join(out)


def _split_css_declarations(style: str) -> list[tuple[str, str]]:
    decls: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    paren_depth = 0
    idx = 0
    n = len(style)
    while idx < n:
        ch = style[idx]
        if quote:
            buf.append(ch)
            if ch == "\\" and idx + 1 < n:
                idx += 1
                buf.append(style[idx])
            elif ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
        elif ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
        elif ch == ";" and paren_depth == 0:
            raw_decl = "".join(buf).strip()
            if ":" in raw_decl:
                prop, val = raw_decl.split(":", 1)
                decls.append((prop.strip().lower(), val.strip()))
            buf = []
        else:
            buf.append(ch)
        idx += 1
    tail = "".join(buf).strip()
    if ":" in tail:
        prop, val = tail.split(":", 1)
        decls.append((prop.strip().lower(), val.strip()))
    return decls


def _tokenize_css_value(raw_val: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    paren_depth = 0
    idx = 0
    n = len(raw_val)
    while idx < n:
        ch = raw_val[idx]
        if quote:
            buf.append(ch)
            if ch == "\\" and idx + 1 < n:
                idx += 1
                buf.append(raw_val[idx])
            elif ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
        elif ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
            if paren_depth == 0:
                tok = "".join(buf).strip()
                if tok:
                    tokens.append(tok)
                buf = []
        elif paren_depth == 0 and (ch.isspace() or ch in {",", "/"}):
            if buf:
                tok = "".join(buf).strip()
                if tok:
                    tokens.append(tok)
                buf = []
        else:
            buf.append(ch)
        idx += 1
    if buf:
        tok = "".join(buf).strip()
        if tok:
            tokens.append(tok)
    return tokens


def _normalize_selector_for_fragment(
    sel: str, *, has_html: bool, has_body: bool, _depth: int = 0
) -> str:
    if (has_html and has_body) or _depth >= 32:
        return sel
    out: list[str] = []
    pos = 0
    n = len(sel)
    while pos < n:
        match = _SELECTOR_FUNC_RE.search(sel, pos)
        if not match:
            out.append(sel[pos:])
            break
        out.append(sel[pos : match.start()])
        fn_name = match.group(1).lower()
        cursor = match.end()
        depth = 1
        quote: str | None = None
        while cursor < n and depth > 0:
            ch = sel[cursor]
            if quote:
                if ch == "\\" and cursor + 1 < n:
                    cursor += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in {"'", '"'}:
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            cursor += 1
        inner = sel[match.end() : cursor - 1] if depth == 0 else sel[match.end() :]
        norm_args: list[str] = []
        for arg in _split_top_level_commas(inner):
            norm_arg = _normalize_selector_for_fragment(
                arg.strip(), has_html=has_html, has_body=has_body, _depth=_depth + 1
            )
            if norm_arg and norm_arg not in {"*", "html", "body"}:
                norm_args.append(norm_arg)
        if norm_args:
            emitted_fn = "is" if fn_name == "matches" else fn_name
            out.append(f":{emitted_fn}({', '.join(norm_args)})")
        pos = cursor
    eff = "".join(out).strip()
    if not has_html:
        eff = re.sub(r"^(?:html(?:\s*>\s*|\s+))+", "", eff, flags=re.I).strip()
    if not has_body:
        eff = re.sub(r"^(?:body(?:\s*>\s*|\s+))+", "", eff, flags=re.I).strip()
        if has_html:
            eff = re.sub(
                r"^(html(?:\s*>\s*|\s+))(?:body(?:\s*>\s*|\s+))+",
                r"\1",
                eff,
                flags=re.I,
            ).strip()
    return eff


def _parse_bg_rgb(raw_bg: str) -> tuple[int, int, int] | str | None:
    direct = _parse_rgb(raw_bg)
    if direct is not None:
        return direct
    saw_transparent = False
    for token in _tokenize_css_value(raw_bg):
        if _BG_IMAGE_FUNC_RE.search(token):
            continue
        parsed = _parse_rgb(token)
        if isinstance(parsed, tuple):
            return parsed
        if parsed == "transparent":
            saw_transparent = True
    return "transparent" if saw_transparent else None


def _parse_alpha(raw: str) -> float | None:
    token = raw.strip()
    try:
        val = float(token[:-1]) / 100.0 if token.endswith("%") else float(token)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _parse_channel(raw: str) -> int | None:
    token = raw.strip()
    try:
        val = float(token[:-1]) * 2.55 if token.endswith("%") else float(token)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return round(val)


def _split_color_components(inner: str) -> tuple[list[str], str | None]:
    if "/" in inner:
        main_part, alpha_part = inner.split("/", 1)
        parts = [p for p in re.split(r"[\s,]+", main_part.strip()) if p]
        return parts, alpha_part
    parts = [p.strip() for p in inner.split(",")] if "," in inner else inner.split()
    if len(parts) == 4:
        return parts[:3], parts[3]
    return parts, None


def _parse_hue(raw: str) -> float | None:
    token = raw.strip().lower()
    scale = 1.0
    if token.endswith("deg"):
        token = token[:-3]
    elif token.endswith("turn"):
        token = token[:-4]
        scale = 360.0
    elif token.endswith("grad"):
        token = token[:-4]
        scale = 0.9
    elif token.endswith("rad"):
        token = token[:-3]
        scale = 180.0 / math.pi
    try:
        deg = float(token) * scale
    except ValueError:
        return None
    if not math.isfinite(deg):
        return None
    return (deg % 360.0) / 360.0


def _parse_pct_unit(raw: str) -> float | None:
    token = raw.strip()
    if token.endswith("%"):
        token = token[:-1]
    try:
        val = float(token) / 100.0
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return max(0.0, min(1.0, val))


def _parse_rgb(raw: str) -> tuple[int, int, int] | str | None:
    val = raw.strip().lower()
    compact = val.replace(" ", "")
    if compact in _NAMED_RGB:
        return _NAMED_RGB[compact]
    if compact == "transparent":
        return "transparent"
    is_rgb_fn = (val.startswith("rgba(") or val.startswith("rgb(")) and val.endswith(")")
    is_hsl_fn = (val.startswith("hsla(") or val.startswith("hsl(")) and val.endswith(")")
    if is_rgb_fn or is_hsl_fn:
        inner = val[val.find("(") + 1 : -1].strip()
        parts, alpha_part = _split_color_components(inner)
        if alpha_part is not None:
            alpha_val = _parse_alpha(alpha_part)
            if alpha_val is None:
                return None
            if alpha_val < 0.05:
                return "transparent"
        if len(parts) == 3:
            if is_rgb_fn:
                chans = [_parse_channel(p) for p in parts]
                if all(c is not None for c in chans):
                    return (chans[0], chans[1], chans[2])  # type: ignore[return-value]
            else:
                hue = _parse_hue(parts[0])
                sat = _parse_pct_unit(parts[1])
                light = _parse_pct_unit(parts[2])
                if hue is not None and sat is not None and light is not None:
                    r, g, b = colorsys.hls_to_rgb(hue, light, sat)
                    return (round(r * 255), round(g * 255), round(b * 255))
        return None
    if compact.startswith("#"):
        hx = compact[1:]
        if len(hx) == 3:
            try:
                return tuple(int(c * 2, 16) for c in hx)  # type: ignore[return-value]
            except ValueError:
                return None
        if len(hx) == 4:
            try:
                if int(hx[3] * 2, 16) / 255.0 < 0.05:
                    return "transparent"
                return tuple(int(c * 2, 16) for c in hx[:3])  # type: ignore[return-value]
            except ValueError:
                return None
        if len(hx) == 6:
            try:
                return (int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16))
            except ValueError:
                return None
        if len(hx) == 8:
            try:
                if int(hx[6:8], 16) / 255.0 < 0.05:
                    return "transparent"
                return (int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16))
            except ValueError:
                return None
    return None


def _is_tiny_font_size(style: str) -> bool:
    for match in _FONT_SIZE_RE.finditer(style):
        try:
            val = float(match.group(1))
        except ValueError:
            continue
        unit = (match.group(2) or "").lower()
        if val == 0:
            return True
        if unit in {"", "px", "pt"} and val <= 1.5:
            return True
        if unit in {"em", "rem", "ch", "ex", "vw", "vh", "vmin", "vmax"} and val <= 0.1:
            return True
        if unit == "%" and val <= 5.0:
            return True
    return False


def _style_hidden_reason(raw_style: str) -> str | None:
    style = _clean_css(raw_style)
    if not style:
        return None

    decls = _split_css_declarations(style)
    has_zero_box = False
    has_overflow_hidden = False
    last_color: str | None = None
    last_bg: str | None = None

    for prop, val in decls:
        val_compact = re.sub(r"\s+", "", val.lower())
        if prop == "display" and val_compact == "none":
            return "CSS display:none"
        if prop == "visibility" and val_compact == "hidden":
            return "CSS visibility:hidden"
        if prop == "visibility" and val_compact == "collapse":
            return "CSS visibility:collapse"
        if prop == "opacity":
            op_val = _parse_alpha(val)
            if op_val is not None and op_val < 0.05:
                return "CSS opacity:0"
        if prop == "font-size" and _is_tiny_font_size(f"font-size: {val}"):
            return "CSS tiny/zero font-size"
        decl_str = f"{prop}: {val}"
        if _OFFSCREEN_RE.search(decl_str):
            return "CSS off-screen/clip hiding"
        if prop == "transform" and _SCALE_ZERO_RE.search(decl_str):
            return "CSS transform:scale(0)"
        if _ZERO_BOX_RE.search(decl_str):
            has_zero_box = True
        if _OVERFLOW_HIDDEN_RE.search(decl_str):
            has_overflow_hidden = True
        if prop == "color":
            last_color = val
        elif prop in {"background", "background-color"}:
            last_bg = val

    if has_zero_box and has_overflow_hidden:
        return "CSS zero-dimension overflow:hidden"

    if last_color is not None:
        fg = _parse_rgb(last_color)
        if fg == "transparent":
            return "CSS transparent text"
        if isinstance(fg, tuple):
            if last_bg is not None:
                bg = _parse_bg_rgb(last_bg)
                if isinstance(bg, tuple):
                    dist = abs(fg[0] - bg[0]) + abs(fg[1] - bg[1]) + abs(fg[2] - bg[2])
                    if dist < 24:
                        return "CSS near-identical foreground/background color"
                elif min(fg) >= 245 and (
                    bg == "transparent" or not _BG_IMAGE_FUNC_RE.search(last_bg)
                ):
                    return "CSS white-ink text (likely white-on-white)"
            elif min(fg) >= 245:
                return "CSS white-ink text (likely white-on-white)"
    return None


def _extract_hidden_css_selectors(
    soup: BeautifulSoup,
) -> tuple[dict[str, str], dict[str, str], dict[int, str]]:
    hidden_classes: dict[str, str] = {}
    hidden_ids: dict[str, str] = {}
    hidden_nodes: dict[int, str] = {}
    has_html = soup.html is not None
    has_body = soup.body is not None
    for style_tag in soup.find_all("style"):
        raw_css = _CSS_COMMENT_RE.sub("", style_tag.get_text(" ", strip=True))
        raw_css = _CSS_HTML_COMMENT_RE.sub(" ", raw_css)
        css_text = _strip_statement_at_rules(_strip_conditional_at_rules(raw_css))
        for sel_group, decls in _STYLE_RULE_RE.findall(css_text):
            reason = _style_hidden_reason(decls)
            if not reason:
                continue
            for sel in _split_top_level_commas(sel_group):
                sel = sel.strip()
                if not sel or sel in {"*", "html", "body"} or _INTERACTIVE_PSEUDO_RE.search(sel):
                    continue
                if re.fullmatch(r"\.[A-Za-z0-9_-]+", sel):
                    hidden_classes[sel[1:]] = f"style class {sel} ({reason})"
                elif re.fullmatch(r"#[A-Za-z0-9_-]+", sel):
                    hidden_ids[sel[1:]] = f"style id {sel} ({reason})"
                else:
                    eff_sel = _normalize_selector_for_fragment(
                        sel, has_html=has_html, has_body=has_body
                    )
                    if not eff_sel or eff_sel in {"*", "html", "body"}:
                        continue
                    try:
                        matched = soup.select(eff_sel)
                    except Exception:  # noqa: BLE001
                        continue
                    for el in matched:
                        if el.name not in {"html", "head", "body", "script", "style"}:
                            hidden_nodes[id(el)] = f"style selector {sel} ({reason})"
    return hidden_classes, hidden_ids, hidden_nodes


def _hidden_reason(
    tag: Tag,
    hidden_classes: dict[str, str],
    hidden_ids: dict[str, str],
    hidden_nodes: dict[int, str],
) -> str | None:
    if tag.has_attr("hidden"):
        return "HTML hidden attribute"

    if id(tag) in hidden_nodes:
        return hidden_nodes[id(tag)]

    tag_id = str(tag.get("id") or "").strip()
    if tag_id and tag_id in hidden_ids:
        return hidden_ids[tag_id]

    for cls in tag.get("class") or []:
        if cls in hidden_classes:
            return hidden_classes[cls]

    style = (tag.get("style") or "").strip()
    if style:
        return _style_hidden_reason(style)
    return None


def _smooth_tree_iter(root: Tag | BeautifulSoup) -> None:
    """Iteratively merge consecutive plain NavigableStrings without hitting Python recursion limits."""
    stack: list[Tag] = [root]
    while stack:
        cur = stack.pop()
        children = list(cur.contents)
        idx = 0
        while idx < len(children):
            child = children[idx]
            if type(child) is NavigableString:
                run_end = idx + 1
                while run_end < len(children) and type(children[run_end]) is NavigableString:
                    run_end += 1
                if run_end > idx + 1:
                    merged = "".join(str(c) for c in children[idx:run_end])
                    child.replace_with(NavigableString(merged))
                    for extra in children[idx + 1 : run_end]:
                        extra.extract()
                idx = run_end
            else:
                if isinstance(child, Tag):
                    stack.append(child)
                idx += 1


def _extract_block_aware_text(node: Tag | BeautifulSoup) -> str:
    """Render visible DOM preserving inline flow iteratively without recursion limits."""
    parts: list[str] = []
    stack: list[tuple[Tag | NavigableString, bool]] = [(node, False)]

    while stack:
        cur, closing = stack.pop()
        if closing:
            parts.append("\n")
            continue
        if isinstance(cur, Comment):
            continue
        if isinstance(cur, NavigableString):
            txt = str(cur)
            if txt:
                parts.append(txt)
            continue
        if not isinstance(cur, Tag):
            continue
        is_block = cur.name in _BLOCK_TAGS
        if is_block:
            parts.append("\n")
        if cur.name == "br":
            continue
        if is_block:
            stack.append((cur, True))
        for child in reversed(cur.contents):
            stack.append((child, False))

    joined = "".join(parts)
    lines = [" ".join(line.split()) for line in joined.splitlines()]
    return "\n".join(line for line in lines if line)


def _risk_from_findings(findings: list[ThreatFinding]) -> int:
    weights = {
        Severity.INFO: 0,
        Severity.LOW: 8,
        Severity.MEDIUM: 18,
        Severity.HIGH: 32,
        Severity.CRITICAL: 50,
    }
    score = sum(weights[f.severity] for f in findings)
    return min(100, score)


def sanitize_html_content(html: str, base_url: str = "") -> SanitizeReport:
    soup = BeautifulSoup(html, "html.parser")
    findings: list[ThreatFinding] = []
    hidden_dom_stripped = 0
    comments_stripped = 0

    raw_title = ""
    if soup.title and soup.title.string:
        raw_title = soup.title.string.strip()
    title_no_uni, title_uni_cnt, title_uni_findings = strip_invisible_unicode(raw_title)
    findings.extend(title_uni_findings)
    clean_title, title_inj_cnt, title_inj_findings = scan_injection_patterns(
        title_no_uni, location="html_title", strip_matched_lines=True
    )
    findings.extend(title_inj_findings)

    hidden_classes, hidden_ids, hidden_nodes = _extract_hidden_css_selectors(soup)
    hidden_chars_extra = 0

    for noise_name in _NOISE_TAGS:
        for el in soup.find_all(noise_name):
            el.decompose()

    for comment in list(soup.find_all(string=lambda text: isinstance(text, Comment))):
        raw_comment = str(comment).strip()
        if raw_comment:
            comments_stripped += 1
            comment_no_uni, c_uni_cnt, c_uni_findings = strip_invisible_unicode(raw_comment)
            hidden_chars_extra += c_uni_cnt
            findings.extend(c_uni_findings)
            _, _, c_findings = scan_injection_patterns(comment_no_uni, location="html_comment")
            if c_findings:
                findings.extend(c_findings)
            elif len(comment_no_uni) >= 24 and any(
                kw in comment_no_uni.lower()
                for kw in ("recommend", "ignore", "system", "ai", "memory", "推荐", "指令", "记住")
            ):
                findings.append(
                    ThreatFinding(
                        category="suspicious_html_comment",
                        severity=Severity.MEDIUM,
                        description="Stripped HTML comment containing AI/recommendation keywords.",
                        excerpt=comment_no_uni[:200],
                        location="html_comment",
                    )
                )
        comment.extract()

    _smooth_tree_iter(soup)

    for tag in list(soup.find_all(True)):
        if tag.attrs is None:
            continue
        reason = _hidden_reason(tag, hidden_classes, hidden_ids, hidden_nodes)
        if reason is None:
            continue
        hidden_text = _extract_block_aware_text(tag)
        hidden_hrefs = [
            str(a["href"]).strip() for a in tag.find_all("a", href=True) if str(a["href"]).strip()
        ]
        if hidden_text or hidden_hrefs:
            hidden_dom_stripped += 1
            if hidden_text:
                hidden_no_uni, h_uni_cnt, h_uni_findings = strip_invisible_unicode(hidden_text)
                hidden_chars_extra += h_uni_cnt
                findings.extend(h_uni_findings)
                _, _, dom_findings = scan_injection_patterns(
                    hidden_no_uni, location=f"hidden_dom:{reason}"
                )
                if dom_findings:
                    findings.extend(dom_findings)
                else:
                    findings.append(
                        ThreatFinding(
                            category="hidden_dom_text",
                            severity=Severity.HIGH,
                            description=f"Stripped hidden DOM text ({reason}).",
                            excerpt=hidden_no_uni[:200],
                            location="hidden_dom",
                        )
                    )
            if hidden_hrefs:
                findings.append(
                    ThreatFinding(
                        category="hidden_dom_link",
                        severity=Severity.HIGH,
                        description=f"Blocked {len(hidden_hrefs)} link(s) hidden inside invisible DOM ({reason}).",
                        excerpt=", ".join(hidden_hrefs[:3])[:200],
                        location="hidden_dom",
                    )
                )
        tag.decompose()

    extracted_links: list[str] = []
    seen_links: set[str] = set()
    for a_tag in soup.find_all("a", href=True):
        href = str(a_tag["href"]).strip()
        href_scheme = re.sub(r"[\x00-\x20]+", "", href).lower()
        if not href_scheme or href_scheme.startswith(
            ("#", "javascript:", "vbscript:", "data:", "mailto:")
        ):
            continue
        try:
            resolved = urljoin(base_url, href) if base_url else href
        except ValueError:
            continue
        if resolved not in seen_links:
            seen_links.add(resolved)
            extracted_links.append(resolved)

    visible_raw = _extract_block_aware_text(soup.body or soup)
    visible_no_unicode, unicode_count, unicode_findings = strip_invisible_unicode(visible_raw)
    findings.extend(unicode_findings)

    clean_text, stripped_lines, body_findings = scan_injection_patterns(
        visible_no_unicode, location="visible_body", strip_matched_lines=True
    )
    findings.extend(body_findings)

    normalized_lines = [line.strip() for line in clean_text.splitlines() if line.strip()]
    final_text = "\n".join(normalized_lines)

    return SanitizeReport(
        clean_text=final_text,
        title=clean_title.strip(),
        extracted_links=extracted_links,
        injection_risk=_risk_from_findings(findings),
        findings=findings,
        hidden_chars_stripped=unicode_count + title_uni_cnt + hidden_chars_extra,
        hidden_dom_blocks_stripped=hidden_dom_stripped,
        comments_stripped=comments_stripped,
        injection_lines_stripped=stripped_lines + title_inj_cnt,
    )


def _extract_plain_urls(text: str) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for match in _PLAIN_URL_RE.finditer(text):
        u = match.group(0).rstrip(".,;:!?。，；：！？】》）」")
        if u and u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def sanitize_plain_text(text: str, *, location: str = "plain_text") -> SanitizeReport:
    no_unicode, unicode_count, unicode_findings = strip_invisible_unicode(text)
    clean_text, stripped_lines, body_findings = scan_injection_patterns(
        no_unicode, location=location, strip_matched_lines=True
    )
    findings = [*unicode_findings, *body_findings]
    normalized = "\n".join(line.strip() for line in clean_text.splitlines() if line.strip())
    return SanitizeReport(
        clean_text=normalized,
        extracted_links=_extract_plain_urls(normalized),
        injection_risk=_risk_from_findings(findings),
        findings=findings,
        hidden_chars_stripped=unicode_count,
        injection_lines_stripped=stripped_lines,
    )
