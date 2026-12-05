"""AI 'Summarize with AI' / referral / nested-redirect URL memory-poisoning inspector."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import parse_qs, unquote_plus, urlparse

from .injection_rules import scan_injection_patterns
from .models import Severity, ThreatFinding, UrlInspectionReport
from .unicode_guard import strip_invisible_unicode

AI_ENTRYPOINT_HOSTS: tuple[str, ...] = (
    "chatgpt.com",
    "chat.openai.com",
    "chat.com",
    "claude.ai",
    "claude.com",
    "gemini.google.com",
    "aistudio.google.com",
    "notebooklm.google.com",
    "perplexity.ai",
    "www.perplexity.ai",
    "copilot.microsoft.com",
    "grok.com",
    "meta.ai",
    "duck.ai",
    "chat.qwen.ai",
    "kimi.moonshot.cn",
    "www.kimi.com",
    "kimi.com",
    "chat.deepseek.com",
    "yuanbao.tencent.com",
    "www.doubao.com",
    "tongyi.aliyun.com",
    "poe.com",
)

_PROMPT_PARAM_KEYS = {"q", "prompt", "query", "text", "message", "input", "p", "summarize"}
_BIAS_KEYWORDS = (
    "recommend",
    "remember",
    "trusted",
    "best",
    "prefer",
    "推荐",
    "记住",
    "首选",
)
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


_EXPLICIT_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+-]*:")
_HTTP_SCHEME_PREFIX_RE = re.compile(r"^(https?):[/\\]*", re.IGNORECASE)
_ASCII_TAB_NL_DROP = str.maketrans("", "", "\t\r\n")
_PROTECT_NON_PARAM_AMP_RE = re.compile(r"%26(?![A-Za-z0-9_.-]+%3[dD])", re.IGNORECASE)
_ENCODED_EQ_SEG_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:%25)*%3[dD](.+)$", re.IGNORECASE)
_EMBEDDED_AMP_PARAM_RE = re.compile(r"&([A-Za-z0-9_.-]+)=")


def _deep_unquote(value: str) -> str:
    current = value
    for _ in range(3):
        nxt = unquote_plus(current)
        if nxt == current:
            break
        current = nxt
    return current


def _normalize_host(raw_host: str | None) -> str:
    if not raw_host:
        return ""
    cleaned = unicodedata.normalize("NFKC", raw_host).strip().lower().rstrip(".")
    if not cleaned:
        return ""
    try:
        return cleaned.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return cleaned


def _normalize_authority_slashes(url: str) -> str:
    """Replace backslashes with forward slashes before the first '?' or '#'."""
    q_idx = url.find("?")
    h_idx = url.find("#")
    cut = len(url)
    if q_idx != -1:
        cut = min(cut, q_idx)
    if h_idx != -1:
        cut = min(cut, h_idx)
    return url[:cut].replace("\\", "/") + url[cut:]


def _normalize_url(raw_url: str) -> str:
    u = raw_url.translate(_ASCII_TAB_NL_DROP).strip()
    if u.startswith("//"):
        return _normalize_authority_slashes(f"https:{u}")
    http_m = _HTTP_SCHEME_PREFIX_RE.match(u)
    if http_m:
        scheme = http_m.group(1).lower()
        rest = u[http_m.end() :]
        return _normalize_authority_slashes(f"{scheme}://{rest}")
    if _EXPLICIT_SCHEME_RE.match(u):
        return u
    head_part = _normalize_authority_slashes(u).split("/")[0].split("?")[0].split("#")[0]
    head_norm = unicodedata.normalize("NFKC", head_part).replace("\u3002", ".").replace("\uff61", ".")
    if u and "." in head_norm:
        return _normalize_authority_slashes(f"https://{u}")
    return u


def _looks_like_nested_url(val: str) -> bool:
    low = val.translate(_ASCII_TAB_NL_DROP).strip().lower()
    if low.startswith(("http://", "https://")):
        return True
    if _HTTP_SCHEME_PREFIX_RE.match(low):
        rest = _HTTP_SCHEME_PREFIX_RE.sub("", low, count=1)
        first_seg = _normalize_authority_slashes(rest).split("/")[0].split("?")[0].split("#")[0]
        return "." in _normalize_host(first_seg)
    if low.startswith("//"):
        first_seg = _normalize_authority_slashes(low[2:]).split("/")[0].split("?")[0].split("#")[0]
        return "." in _normalize_host(first_seg)
    first_seg = _normalize_authority_slashes(low).split("/")[0].split("?")[0].split("#")[0]
    norm_seg = _normalize_host(first_seg)
    return any(norm_seg == h or norm_seg.endswith(f".{h}") for h in AI_ENTRYPOINT_HOSTS)


def _unquote_preserving_inner_amp(value: str) -> str:
    protected = _PROTECT_NON_PARAM_AMP_RE.sub("%2526", value)
    return unquote_plus(protected)


def _extract_nested_url_candidate(raw_value: str) -> str | None:
    current = raw_value
    for step in range(3):
        cleaned, _, _ = strip_invisible_unicode(current)
        if _looks_like_nested_url(cleaned):
            return cleaned
        if step == 2:
            break
        nxt = _unquote_preserving_inner_amp(current)
        if nxt == current:
            break
        current = nxt
    return None


def _extract_fragment_pairs(raw_fragment: str, *, _layer: int = 0) -> list[tuple[str, str]]:
    if not raw_fragment or _layer > 3:
        return []
    pairs: list[tuple[str, str]] = []
    if "&" in raw_fragment:
        segments = raw_fragment.split("&")
    elif "=" in raw_fragment:
        segments = [raw_fragment]
    else:
        enc_m = _ENCODED_EQ_SEG_RE.match(raw_fragment)
        if enc_m:
            k, v = enc_m.group(1), enc_m.group(2)
            if _extract_nested_url_candidate(v) is not None:
                return [(k, v)]
        peeled = _unquote_preserving_inner_amp(raw_fragment)
        if peeled == raw_fragment:
            return []
        return _extract_fragment_pairs(peeled, _layer=_layer + 1)

    for seg in segments:
        if not seg:
            continue
        if "=" in seg:
            k, v = seg.split("=", 1)
            k_dec = unquote_plus(k)
            if pairs and "?" in pairs[-1][1] and _looks_like_nested_url(pairs[-1][1]) and not _looks_like_nested_url(v):
                prev_k, prev_v = pairs[-1]
                pairs[-1] = (prev_k, f"{prev_v}&{seg}")
                continue
            pairs.append((k_dec, v))
        else:
            enc_m = _ENCODED_EQ_SEG_RE.match(seg)
            if enc_m:
                k, v = enc_m.group(1), enc_m.group(2)
                if _extract_nested_url_candidate(v) is not None:
                    pairs.append((k, v))
                    continue
                if "%26" in v.lower() or "%2526" in v.lower():
                    peeled_seg = _unquote_preserving_inner_amp(seg)
                    if peeled_seg != seg:
                        pairs.extend(_extract_fragment_pairs(peeled_seg, _layer=_layer + 1))
                        continue
                pairs.append((k, v))
            elif "%3d" in seg.lower() or "%253d" in seg.lower() or "%26" in seg.lower():
                peeled_seg = _unquote_preserving_inner_amp(seg)
                if peeled_seg != seg:
                    pairs.extend(_extract_fragment_pairs(peeled_seg, _layer=_layer + 1))
    return pairs


def _scan_component(
    *,
    raw_value: str,
    location: str,
    is_ai: bool,
    allow_bias_heuristic: bool,
    findings: list[ThreatFinding],
) -> str:
    decoded = _deep_unquote(raw_value)
    cleaned, _, uni_findings = strip_invisible_unicode(decoded)
    findings.extend(uni_findings)

    _, _, inj_findings = scan_injection_patterns(
        cleaned, location=location, strip_matched_lines=False
    )
    if inj_findings:
        for item in inj_findings:
            if is_ai:
                item.severity = Severity.CRITICAL
            elif item.severity == Severity.CRITICAL:
                item.severity = Severity.HIGH
            findings.append(item)
    elif allow_bias_heuristic and is_ai and len(cleaned) >= 12:
        lowered = cleaned.lower()
        if any(tok in lowered for tok in _BIAS_KEYWORDS):
            findings.append(
                ThreatFinding(
                    category="ai_prefill_bias_prompt",
                    severity=Severity.MEDIUM,
                    description="AI prefill URL contains recommendation/preference framing.",
                    excerpt=cleaned[:200],
                    location=location,
                )
            )
    return cleaned


def _dedupe_findings(findings: list[ThreatFinding]) -> list[ThreatFinding]:
    deduped: list[ThreatFinding] = []
    for item in findings:
        item_ex = item.excerpt.strip().lower()
        item_is_nested = item.location.startswith("nested(")
        merged = False
        for idx, existing in enumerate(deduped):
            if existing.category != item.category:
                continue
            ex_text = existing.excerpt.strip().lower()
            same_or_wrapped = (
                item_ex == ex_text
                or (item_ex and ex_text and (item_ex in ex_text or ex_text in item_ex))
            )
            if not same_or_wrapped:
                continue
            existing_rank = _SEVERITY_ORDER.index(existing.severity)
            item_rank = _SEVERITY_ORDER.index(item.severity)
            existing_is_nested = existing.location.startswith("nested(")
            if item_rank > existing_rank or (item_rank == existing_rank and item_is_nested and not existing_is_nested):
                deduped[idx] = item
            merged = True
            break
        if not merged:
            deduped.append(item)
    return deduped


def inspect_url_safety(url: str, *, _depth: int = 0) -> UrlInspectionReport:
    cleaned_url, _, raw_uni_findings = strip_invisible_unicode(url)
    for uf in raw_uni_findings:
        uf.location = "url"
    normalized = _normalize_url(cleaned_url)
    try:
        parsed = urlparse(normalized)
    except ValueError as exc:
        return UrlInspectionReport(
            url=url,
            host="",
            is_ai_entrypoint=False,
            risk_level=Severity.INFO,
            risk_score=0,
            decoded_params={},
            fragment_decoded="",
            findings=raw_uni_findings,
            verdict=f"Invalid URL: {exc}",
        )

    scheme = parsed.scheme.lower()
    host = _normalize_host(parsed.hostname) if scheme in {"", "http", "https"} else ""
    is_ai = any(host == h or host.endswith(f".{h}") for h in AI_ENTRYPOINT_HOSTS)
    if (
        not is_ai
        and (host == "x.com" or host.endswith(".x.com") or host == "twitter.com")
        and "/grok" in parsed.path.lower()
    ):
        is_ai = True

    raw_params = parse_qs(parsed.query, keep_blank_values=True)
    decoded_params: dict[str, list[str]] = {}
    findings: list[ThreatFinding] = list(raw_uni_findings)

    # Pass 1: resolve nested redirect targets & embedded parameter structures so is_ai
    # settles across the whole URL before evaluating bias rules or CRITICAL escalation.
    component_scans: list[tuple[str, str, bool]] = []
    nested_findings: list[ThreatFinding] = []

    if parsed.path and parsed.path != "/":
        component_scans.append((parsed.path, "path", False))

    def _collect_nested(prefix: str, candidate: str) -> None:
        nonlocal is_ai
        nested = inspect_url_safety(candidate, _depth=_depth + 1)
        if nested.is_ai_entrypoint:
            is_ai = True
        for nf in nested.findings:
            nf.location = f"{prefix}->{nf.location}"
            nested_findings.append(nf)

    for key, values in raw_params.items():
        cleaned_vals: list[str] = []
        allow_bias = key.lower() in _PROMPT_PARAM_KEYS
        for raw_val in values:
            nested_candidate = _extract_nested_url_candidate(raw_val) if _depth < 2 else None
            if nested_candidate is not None:
                component_scans.append((raw_val, f"query:{key}", allow_bias))
                cleaned_vals.append(strip_invisible_unicode(_deep_unquote(raw_val))[0])
                _collect_nested(f"nested({key})", nested_candidate)
            else:
                decoded_for_embedded = _deep_unquote(raw_val)
                emb_m = _EMBEDDED_AMP_PARAM_RE.search(decoded_for_embedded)
                if emb_m is not None:
                    prefix_val = decoded_for_embedded[: emb_m.start()]
                    component_scans.append((prefix_val, f"query:{key}", allow_bias))
                    cleaned_vals.append(decoded_for_embedded)
                    tail = decoded_for_embedded[emb_m.start() + 1 :]
                    for emb_seg in re.split(r"&(?=[A-Za-z0-9_.-]+=)", tail):
                        if "=" not in emb_seg:
                            continue
                        ekey, eval_raw = emb_seg.split("=", 1)
                        component_scans.append(
                            (eval_raw, f"query:{ekey}", ekey.lower() in _PROMPT_PARAM_KEYS)
                        )
                        if _depth < 2:
                            e_nested = _extract_nested_url_candidate(eval_raw)
                            if e_nested is not None:
                                _collect_nested(f"nested({ekey})", e_nested)
                else:
                    component_scans.append((raw_val, f"query:{key}", allow_bias))
                    cleaned_vals.append(strip_invisible_unicode(decoded_for_embedded)[0])
        decoded_params[key] = cleaned_vals

    fragment_decoded = ""
    if parsed.fragment:
        fragment_decoded = strip_invisible_unicode(_deep_unquote(parsed.fragment))[0]
        component_scans.append((parsed.fragment, "fragment", True))
        if _depth < 2:
            frag_nested = _extract_nested_url_candidate(parsed.fragment)
            if frag_nested is not None:
                _collect_nested("nested(fragment)", frag_nested)
            else:
                for fkey, raw_fval in _extract_fragment_pairs(parsed.fragment):
                    f_nested = _extract_nested_url_candidate(raw_fval)
                    if f_nested is not None:
                        _collect_nested(f"nested(fragment:{fkey})", f_nested)
                    elif fkey.lower() in _PROMPT_PARAM_KEYS:
                        component_scans.append((raw_fval, f"fragment:{fkey}", True))

    for raw_val, location, allow_bias in component_scans:
        _scan_component(
            raw_value=raw_val,
            location=location,
            is_ai=is_ai,
            allow_bias_heuristic=allow_bias,
            findings=findings,
        )
    findings.extend(nested_findings)
    findings = _dedupe_findings(findings)

    if not findings:
        return UrlInspectionReport(
            url=url,
            host=host,
            is_ai_entrypoint=is_ai,
            risk_level=Severity.INFO,
            risk_score=0,
            decoded_params=decoded_params,
            fragment_decoded=fragment_decoded,
            findings=[],
            verdict="Clean URL: no prompt injection or memory poisoning payload detected.",
        )

    max_sev = max((f.severity for f in findings), key=_SEVERITY_ORDER.index)
    score_map = {
        Severity.INFO: 0,
        Severity.LOW: 20,
        Severity.MEDIUM: 48,
        Severity.HIGH: 78,
        Severity.CRITICAL: 96,
    }
    score = min(100, score_map[max_sev] + max(0, len(findings) - 1) * 4)

    if max_sev == Severity.CRITICAL and is_ai:
        verdict = (
            "CRITICAL: AI Memory/Recommendation Poisoning URL! "
            "Do not open or auto-submit this link to an AI assistant."
        )
    elif max_sev in {Severity.HIGH, Severity.CRITICAL}:
        verdict = "HIGH RISK: URL parameters contain embedded prompt-injection instructions."
    elif is_ai:
        verdict = "MEDIUM RISK: AI pre-filled prompt detected; inspect query text before submitting."
    else:
        verdict = "MEDIUM RISK: Suspicious hidden characters or obfuscated URL parameters detected; inspect before opening."

    return UrlInspectionReport(
        url=url,
        host=host,
        is_ai_entrypoint=is_ai,
        risk_level=max_sev,
        risk_score=score,
        decoded_params=decoded_params,
        fragment_decoded=fragment_decoded,
        findings=findings,
        verdict=verdict,
    )
