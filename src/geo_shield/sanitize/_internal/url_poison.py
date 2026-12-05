"""AI 'Summarize with AI' / referral / nested-redirect URL memory-poisoning inspector."""

from __future__ import annotations

import re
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


def _normalize_url(raw_url: str) -> str:
    u = raw_url.strip()
    if u.startswith("//") and len(u) > 2:
        return f"https:{u}"
    if _EXPLICIT_SCHEME_RE.match(u):
        return u
    if u and "://" not in u and "." in u.split("/")[0]:
        return f"https://{u}"
    return u


def _looks_like_nested_url(val: str) -> bool:
    low = val.strip().lower()
    if low.startswith(("http://", "https://")):
        return True
    if low.startswith("//") and len(low) > 2:
        first_seg = low[2:].split("/")[0].split("?")[0].split("#")[0].rstrip(".")
        return "." in first_seg
    first_seg = low.split("/")[0].split("?")[0].split("#")[0].rstrip(".")
    return any(first_seg == h or first_seg.endswith(f".{h}") for h in AI_ENTRYPOINT_HOSTS)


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
    host = (parsed.hostname or "").lower().rstrip(".") if scheme in {"", "http", "https"} else ""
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

    if parsed.path and parsed.path != "/":
        _scan_component(
            raw_value=parsed.path,
            location="path",
            is_ai=is_ai,
            allow_bias_heuristic=False,
            findings=findings,
        )

    for key, values in raw_params.items():
        cleaned_vals: list[str] = []
        for raw_val in values:
            nested_candidate = _extract_nested_url_candidate(raw_val) if _depth < 2 else None
            if nested_candidate is not None:
                cleaned = _scan_component(
                    raw_value=raw_val,
                    location=f"query:{key}",
                    is_ai=is_ai,
                    allow_bias_heuristic=(key.lower() in _PROMPT_PARAM_KEYS),
                    findings=findings,
                )
                cleaned_vals.append(cleaned)
                nested = inspect_url_safety(nested_candidate, _depth=_depth + 1)
                if nested.is_ai_entrypoint:
                    is_ai = True
                for nf in nested.findings:
                    nf.location = f"nested({key})->{nf.location}"
                    findings.append(nf)
            else:
                decoded_for_embedded = _deep_unquote(raw_val)
                emb_m = _EMBEDDED_AMP_PARAM_RE.search(decoded_for_embedded)
                if emb_m is not None:
                    prefix_val = decoded_for_embedded[: emb_m.start()]
                    cleaned = _scan_component(
                        raw_value=prefix_val,
                        location=f"query:{key}",
                        is_ai=is_ai,
                        allow_bias_heuristic=(key.lower() in _PROMPT_PARAM_KEYS),
                        findings=findings,
                    )
                    cleaned_vals.append(decoded_for_embedded)
                    tail = decoded_for_embedded[emb_m.start() + 1 :]
                    for emb_seg in re.split(r"&(?=[A-Za-z0-9_.-]+=)", tail):
                        if "=" not in emb_seg:
                            continue
                        ekey, eval_raw = emb_seg.split("=", 1)
                        _scan_component(
                            raw_value=eval_raw,
                            location=f"query:{ekey}",
                            is_ai=is_ai,
                            allow_bias_heuristic=(ekey.lower() in _PROMPT_PARAM_KEYS),
                            findings=findings,
                        )
                        if _depth < 2:
                            e_nested = _extract_nested_url_candidate(eval_raw)
                            if e_nested is not None:
                                nested_e = inspect_url_safety(e_nested, _depth=_depth + 1)
                                if nested_e.is_ai_entrypoint:
                                    is_ai = True
                                for nf in nested_e.findings:
                                    nf.location = f"nested({ekey})->{nf.location}"
                                    findings.append(nf)
                else:
                    cleaned = _scan_component(
                        raw_value=raw_val,
                        location=f"query:{key}",
                        is_ai=is_ai,
                        allow_bias_heuristic=(key.lower() in _PROMPT_PARAM_KEYS),
                        findings=findings,
                    )
                    cleaned_vals.append(cleaned)
        decoded_params[key] = cleaned_vals

    fragment_decoded = ""
    if parsed.fragment:
        fragment_decoded = _scan_component(
            raw_value=parsed.fragment,
            location="fragment",
            is_ai=is_ai,
            allow_bias_heuristic=True,
            findings=findings,
        )
        if _depth < 2:
            frag_nested = _extract_nested_url_candidate(parsed.fragment)
            if frag_nested is not None:
                nested_frag = inspect_url_safety(frag_nested, _depth=_depth + 1)
                if nested_frag.is_ai_entrypoint:
                    is_ai = True
                for nf in nested_frag.findings:
                    nf.location = f"nested(fragment)->{nf.location}"
                    findings.append(nf)
            else:
                for fkey, raw_fval in _extract_fragment_pairs(parsed.fragment):
                    f_nested = _extract_nested_url_candidate(raw_fval)
                    if f_nested is not None:
                        nested_f = inspect_url_safety(f_nested, _depth=_depth + 1)
                        if nested_f.is_ai_entrypoint:
                            is_ai = True
                        for nf in nested_f.findings:
                            nf.location = f"nested(fragment:{fkey})->{nf.location}"
                            findings.append(nf)
                    elif fkey.lower() in _PROMPT_PARAM_KEYS:
                        _scan_component(
                            raw_value=raw_fval,
                            location=f"fragment:{fkey}",
                            is_ai=is_ai,
                            allow_bias_heuristic=True,
                            findings=findings,
                        )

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
