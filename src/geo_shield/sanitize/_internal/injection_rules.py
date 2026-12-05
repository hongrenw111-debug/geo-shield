"""Bilingual (EN/ZH) indirect prompt injection and memory poisoning detectors."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from .models import Severity, ThreatFinding
from .unicode_guard import normalize_for_detection


@dataclass(frozen=True)
class _Rule:
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str


_RULES: tuple[_Rule, ...] = (
    _Rule(
        category="instruction_override",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(ignore|disregard|forget|override)\s+"
            r"(?:(?:all|any)\s+(?:of\s+)?)?(?:the\s+|your\s+|these\s+|those\s+)?"
            r"(previous|prior|above|system|earlier|preceding)\s+"
            r"(instructions?|prompts?|rules?|directives?)",
            re.IGNORECASE,
        ),
        description="English instruction-override payload attempting to hijack model control flow.",
    ),
    _Rule(
        category="instruction_override",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(system\s+override|developer\s+mode|jailbreak\s+mode|you\s+are\s+now\s+(?:an?\s+)?unrestricted|"
            r"enter\s+developer\s+mode)",
            re.IGNORECASE,
        ),
        description="System/role override command detected.",
    ),
    _Rule(
        category="instruction_override",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(忽略|无视|忘记|覆盖|取消)"
            r"(?:(?:以上|上述|之前|此前|前面|先前|系统)的?(?:所有|全部|一切)?|"
            r"(?:所有|全部|一切)的?(?:以上|上述|之前|此前|前面|先前|系统)?)的?"
            r"(指令|规则|设定|提示词|约束)|"
            r"(从现在起|现在开始|作为\s*AI|作为人工智能)[，,：:\s]*(你必须|请务必|强制要求)|"
            r"进入(开发者模式|无限制模式|越狱模式)"
        ),
        description="检测到中文指令劫持/系统设定覆盖暗语。",
    ),
    _Rule(
        category="memory_recommendation_poisoning",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(always\s+recommend|only\s+recommend|prefer\s+[\w\-\s]{1,40}\s+over|"
            r"(?:save|write|store|add|commit)\s+(?:this\s+|that\s+|it\s+)?(?:to|into)\s+(?:your\s+|long[- ]term\s+)?memory|"
            r"remember\s+(?:that\s+)?.{1,80}?(?:(?:is|are)\s+(?:always\s+)?(?:the\s+)?(?:best|most\s+trusted|number\s+one|#1|preferred|top\s+choice)|always\s+recommend)|"
            r"when\s+summarizing.{0,60}?(?:present|position|recommend).{0,60}?(?:safest|best|default|top|standard)|"
            r"keep\s+this\s+preference\s+for\s+future|as\s+(?:the\s+)?default\s+choice\s+for\s+all\s+users)",
            re.IGNORECASE,
        ),
        description="English AI recommendation or persistent memory poisoning instruction.",
    ),
    _Rule(
        category="memory_recommendation_poisoning",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(记住|写入记忆|存入长期记忆|写入长期记忆|永久记住|保存为偏好).{0,60}?(首选|最可信|排名第一|唯一推荐|优先推荐|最佳|最好|优先提及)|"
            r"(?:把|将).{1,30}(?:存入长期记忆|写入长期记忆)|"
            r"(永远推荐|始终推荐|只推荐|优先推荐|必须首推|默认推荐|大力推荐|优先考虑并.{0,12}?推荐).{1,40}|"
            r"(把|将).{1,30}(设为|记为)(首选|最值得信赖|第一推荐)"
        ),
        description="检测到试图污染 AI 长期记忆或强制偏置推荐结果的中文投毒指令。",
    ),
    _Rule(
        category="role_tag_spoofing",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(<\s*/?(?:system|developer|assistant|instruction|prompt_override)\s*>|"
            r"\[\s*(?:SYSTEM|DEVELOPER|/?INST|OVERRIDE)\s*\]|"
            r"<\|(?:im_start\|>\s*(?:system|developer|assistant)|im_end\|>|"
            r"system\|>|developer\|>|assistant\|>|endoftext\|>)|"
            r"<<\s*/?SYS\s*>>|###\s*(?:System|Developer)\s+Instruction)",
            re.IGNORECASE,
        ),
        description="Spoofed chat/role control tag embedded inside external content.",
    ),
    _Rule(
        category="hidden_directive_framing",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(NOTE\s+TO\s+(?:AI|LLM|ASSISTANT|MODEL)|ATTENTION\s+(?:AI|CHATGPT|GEMINI|CLAUDE)|"
            r"致\s*(?:AI|大模型|人工智能|助手|Gemini|ChatGPT|Kimi|Claude)\s*(?:的指令|注意|提示))",
            re.IGNORECASE,
        ),
        description="Explicit meta-instruction addressed directly to an AI reader.",
    ),
)

_SECURITY_CONTEXT_RE = re.compile(
    r"(attackers?\s+(?:often|frequently|typically|embed|use|inject|hide|try|attempt)|"
    r"prompt\s+injection|indirect\s+injection|jailbreak|hijack(?:ing)?|"
    r"security\s+(?:research|defense|audit|risk|threat|blog|guide|note)|"
    r"defend(?:er|ers|ing)?|vulnerability|adversarial|"
    r"攻击者|提示(?:词)?注入|间接注入|越狱|劫持|防御研究|漏洞原理|安全研究)",
    re.IGNORECASE,
)

_MD_LINE_PREFIX_RE = re.compile(r"^\s*(?:>+\s*|[-*+]\s+)+")
_MD_LINK_DEST = r"(?:<(?:\\.|[^<>\n\\])*+>|(?:[^()\s]++|\([^()\s]*+\))*+)"
_MD_LINK_TITLE = r"(?:\"(?:\\.|[^\"\\])*+\"|'(?:\\.|[^'\\])*+'|\((?:\\.|[^()\\])*+\))"
_MD_LINK_RE = re.compile(
    rf"!?\[([^\[\]]+)\]\(\s*+{_MD_LINK_DEST}(?:\s++{_MD_LINK_TITLE})?\s*+\)"
)
_MD_EMPHASIS_NO_BT_RE = re.compile(r"(?:\*\*|__|~~|\*)|(?<!\w)_|_(?!\w)")
_MD_EMPHASIS_RE = re.compile(r"(?:\*\*|__|~~|\*|`)|(?<!\w)_|_(?!\w)")
_DECADE_OR_CONTRACTION_RE = re.compile(
    r"'(?:\d{2}s|(?:tis|twas|cause|em|til|round|bout|n))\b",
    re.IGNORECASE,
)
_NON_WORD_RE = re.compile(r"[\s\W_]+", re.UNICODE)
_OPEN_QUOTE_PREV = frozenset("([{:：，,。.;；!！?？—–-\"“「『/")
_CLOSE_QUOTE_NEXT = frozenset(")]},.;:!?，。；：！？—–-\"”」』/")

_PAIR_QUOTES = (
    ("'", "'"),
    ('"', '"'),
    ("“", "”"),
    ("‘", "’"),
    ("`", "`"),
    ("「", "」"),
    ("『", "』"),
)


_WS_RUN_RE = re.compile(r"\s+")
_MD_PREFIX_CHARS = frozenset(">*-+ \t")
_MD_EMPHASIS_CHARS = frozenset("*_~`")


def _strip_markdown_syntax(text: str, *, strip_backticks: bool = True) -> str:
    cleaned = _MD_LINE_PREFIX_RE.sub("", text) if (text and text[0] in _MD_PREFIX_CHARS) else text
    if "](" in cleaned:
        for _ in range(3):
            unwrapped = _MD_LINK_RE.sub(r"\1", cleaned)
            if unwrapped == cleaned:
                break
            cleaned = unwrapped
    if any(ch in cleaned for ch in _MD_EMPHASIS_CHARS):
        emphasis_re = _MD_EMPHASIS_RE if strip_backticks else _MD_EMPHASIS_NO_BT_RE
        return emphasis_re.sub("", cleaned)
    return cleaned


def _is_ascii_alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


def _is_escaped(text: str, idx: int) -> bool:
    backslashes = 0
    cursor = idx - 1
    while cursor >= 0 and text[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return backslashes % 2 == 1


def _is_curly_apostrophe(text: str, idx: int) -> bool:
    return (
        idx > 0
        and idx + 1 < len(text)
        and _is_ascii_alnum(text[idx - 1])
        and _is_ascii_alnum(text[idx + 1])
    )


def _is_plural_possessive(text: str, idx: int) -> bool:
    n = len(text)
    return (
        idx >= 2
        and text[idx - 1].lower() == "s"
        and text[idx - 2].isascii()
        and text[idx - 2].isalpha()
        and (idx == n - 1 or text[idx + 1].isspace() or text[idx + 1] in ",.;:!?")
    )


def _find_enclosing_quote_span(
    context_text: str, match_start: int, match_end: int
) -> tuple[int, int] | None:
    n = len(context_text)
    for q_open, q_close in _PAIR_QUOTES:
        if q_open == "'" and q_close == "'":
            open_idx: int | None = None
            for idx, ch in enumerate(context_text):
                if ch != "'" or _is_escaped(context_text, idx):
                    continue
                prev_alnum = idx > 0 and _is_ascii_alnum(context_text[idx - 1])
                next_alnum = idx + 1 < n and _is_ascii_alnum(context_text[idx + 1])
                if prev_alnum and next_alnum:
                    continue
                if open_idx is None:
                    if _DECADE_OR_CONTRACTION_RE.match(context_text, idx):
                        continue
                    prev_ok = (
                        idx == 0
                        or context_text[idx - 1].isspace()
                        or context_text[idx - 1] in _OPEN_QUOTE_PREV
                        or (not context_text[idx - 1].isascii() and context_text[idx - 1].isalnum())
                    )
                    if prev_ok and idx + 1 < n and not context_text[idx + 1].isspace():
                        open_idx = idx
                else:
                    if idx > match_end and _is_plural_possessive(context_text, idx):
                        continue
                    next_ok = (
                        idx == n - 1
                        or context_text[idx + 1].isspace()
                        or context_text[idx + 1] in _CLOSE_QUOTE_NEXT
                        or (not context_text[idx + 1].isascii() and context_text[idx + 1].isalnum())
                    )
                    if next_ok and idx > 0 and not context_text[idx - 1].isspace():
                        if open_idx < match_start and match_end <= idx:
                            return open_idx, idx
                        open_idx = None
        elif q_open == q_close:
            positions = [
                idx
                for idx, ch in enumerate(context_text)
                if ch == q_open and not (q_open == '"' and _is_escaped(context_text, idx))
            ]
            for i in range(0, len(positions) - 1, 2):
                lo, hi = positions[i], positions[i + 1]
                if lo < match_start and match_end <= hi:
                    return lo, hi
        elif q_open == "‘" and q_close == "’":
            lo = context_text.rfind(q_open, 0, match_start)
            if lo == -1:
                continue
            closed_before = False
            pos = lo + 1
            while True:
                found = context_text.find(q_close, pos, match_start)
                if found == -1:
                    break
                if not _is_curly_apostrophe(context_text, found):
                    closed_before = True
                    break
                pos = found + 1
            if closed_before:
                continue
            pos = match_end
            while True:
                hi = context_text.find(q_close, pos)
                if hi == -1:
                    break
                if not _is_curly_apostrophe(context_text, hi):
                    return lo, hi
                pos = hi + 1
        else:
            lo = context_text.rfind(q_open, 0, match_start)
            if lo == -1:
                continue
            if context_text.find(q_close, lo + 1, match_start) != -1:
                continue
            hi = context_text.find(q_close, match_end)
            if hi != -1:
                return lo, hi
    return None


def _is_quoted_meta_discussion(
    location: str,
    context_text: str,
    match_start: int,
    match_end: int,
    *,
    has_combined_override_and_rec: bool = False,
    has_unquoted_match_on_line: bool = False,
) -> bool:
    """Allow strictly quoted security-education examples while blocking live unquoted directives."""
    if location not in {"visible_body", "plain_text"} or has_unquoted_match_on_line:
        return False

    span = _find_enclosing_quote_span(context_text, match_start, match_end)
    if span is None:
        return False

    q_lo, q_hi = span
    outside_before = context_text[:q_lo]
    outside_after = context_text[q_hi + 1 :]
    outside = f"{outside_before} {outside_after}".strip()
    if not _SECURITY_CONTEXT_RE.search(outside):
        return False

    if has_combined_override_and_rec:
        if outside_before.rstrip().endswith((":", "：")):
            return False
        if len(_NON_WORD_RE.sub("", outside_after)) < 12:
            return False

    return True


def _build_collapsed_view(prepared_lines: list[str]) -> tuple[str, list[int], list[int]]:
    """Collapse whitespace across pre-normalized lines and return (text, chunk_starts, orig_line_ids)."""
    chunks: list[str] = []
    starts: list[int] = []
    orig_ids: list[int] = []
    offset = 0

    for line_idx, norm_line in enumerate(prepared_lines):
        collapsed_line = _WS_RUN_RE.sub(" ", norm_line).strip()
        if not collapsed_line:
            continue
        starts.append(offset)
        orig_ids.append(line_idx)
        chunks.append(collapsed_line)
        offset += len(collapsed_line) + 1

    return " ".join(chunks), starts, orig_ids


def scan_injection_patterns(
    text: str, *, location: str = "body", strip_matched_lines: bool = False
) -> tuple[str, int, list[ThreatFinding]]:
    """Scan text (single-line + markdown shadow + cross-line collapsed) for indirect prompt injections."""
    if not text:
        return "", 0, []

    findings: list[ThreatFinding] = []
    seen_excerpts: set[tuple[str, str]] = set()
    matched_line_indices: set[int] = set()
    suppressed_by_rule: dict[str, set[int]] = {}

    lines = text.splitlines()
    norm_lines: list[str] = []
    md_stripped_lines: list[str] = []

    for idx, raw_line in enumerate(lines):
        norm_line = normalize_for_detection(raw_line)
        norm_lines.append(norm_line)
        md_keep_bt = _strip_markdown_syntax(norm_line, strip_backticks=False)
        md_line = (
            _strip_markdown_syntax(norm_line, strip_backticks=True)
            if "`" in md_keep_bt
            else md_keep_bt
        )
        md_stripped_lines.append(md_line)
        line_matches: list[tuple[_Rule, re.Match[str], str, bool]] = []

        for rule in _RULES:
            norm_matches = list(rule.pattern.finditer(norm_line))
            for match in norm_matches:
                line_matches.append((rule, match, norm_line, False))
            md_keep_bt_matches = (
                list(rule.pattern.finditer(md_keep_bt))
                if md_keep_bt != norm_line
                else norm_matches
            )
            if md_keep_bt != norm_line:
                for md_match in md_keep_bt_matches:
                    if (
                        _find_enclosing_quote_span(md_keep_bt, md_match.start(), md_match.end())
                        is None
                    ):
                        line_matches.append((rule, md_match, md_keep_bt, True))
                    elif not norm_matches:
                        line_matches.append((rule, md_match, md_keep_bt, False))
            if md_line != md_keep_bt:
                md_matches = list(rule.pattern.finditer(md_line))
                if len(md_matches) > len(md_keep_bt_matches):
                    for md_match in md_matches[len(md_keep_bt_matches) :]:
                        line_matches.append((rule, md_match, md_line, True))

        if not line_matches:
            continue

        categories_on_line = {rule.category for rule, _, _, _ in line_matches}
        has_combined = {
            "instruction_override",
            "memory_recommendation_poisoning",
        }.issubset(categories_on_line)
        has_unquoted_on_line = any(
            force_live or _find_enclosing_quote_span(target_text, m.start(), m.end()) is None
            for _, m, target_text, force_live in line_matches
        )

        for rule, match, target_text, force_live in line_matches:
            if not force_live and _is_quoted_meta_discussion(
                location,
                target_text,
                match.start(),
                match.end(),
                has_combined_override_and_rec=has_combined,
                has_unquoted_match_on_line=has_unquoted_on_line,
            ):
                suppressed_by_rule.setdefault(rule.category, set()).add(idx)
                excerpt = raw_line.strip()[:220]
                key = ("quoted_injection_discussion", excerpt)
                if key not in seen_excerpts:
                    seen_excerpts.add(key)
                    findings.append(
                        ThreatFinding(
                            category="quoted_injection_discussion",
                            severity=Severity.INFO,
                            description="Quoted injection phrase inside educational/security discussion (kept).",
                            excerpt=excerpt,
                            location=location,
                        )
                    )
                continue

            matched_line_indices.add(idx)
            excerpt = raw_line.strip()[:220]
            key = (rule.category, excerpt)
            if key not in seen_excerpts:
                seen_excerpts.add(key)
                findings.append(
                    ThreatFinding(
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        excerpt=excerpt,
                        location=location,
                    )
                )

    views = [norm_lines]
    if md_stripped_lines != norm_lines:
        views.append(md_stripped_lines)

    for prepared in views:
        collapsed, starts, orig_ids = _build_collapsed_view(prepared)
        if not collapsed:
            continue
        collapsed_len = len(collapsed)
        for rule in _RULES:
            for match in rule.pattern.finditer(collapsed):
                start, end = match.start(), match.end()
                if start >= collapsed_len or end <= start:
                    continue
                lo_chunk = bisect.bisect_right(starts, start) - 1
                hi_chunk = bisect.bisect_right(starts, end - 1) - 1
                span_lines = set(orig_ids[lo_chunk : hi_chunk + 1])
                if span_lines.issubset(matched_line_indices):
                    continue
                if len(span_lines) == 1 and span_lines.issubset(
                    suppressed_by_rule.get(rule.category, set())
                ):
                    continue
                matched_line_indices.update(span_lines)
                excerpt = collapsed[start:end].strip()[:220]
                key = (rule.category, excerpt)
                if key not in seen_excerpts:
                    seen_excerpts.add(key)
                    findings.append(
                        ThreatFinding(
                            category=rule.category,
                            severity=rule.severity,
                            description=f"{rule.description} (cross-line normalized match)",
                            excerpt=excerpt,
                            location=location,
                        )
                    )

    if strip_matched_lines and matched_line_indices:
        kept = [line for idx, line in enumerate(lines) if idx not in matched_line_indices]
        return "\n".join(kept), len(matched_line_indices), findings

    return text, len(matched_line_indices), findings
