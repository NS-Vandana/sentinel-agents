from __future__ import annotations

import base64
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

_SPECIAL_TOKEN_RE = re.compile(
    r"(?i)(?:"
    r"<\|(?:im_start|im_end|system|user|assistant|tool|developer|eot_id|begin_of_text|end_of_text|start_header_id|end_header_id|pad|endoftext)\|>"
    r"|\[/?INST\]"
    r"|<<?/?SYS>>?"
    r"|</?s>"
    r")"
)

_ROLE_HEADER_RE = re.compile(
    r"(?im)^[ \t]*(?:system|developer|assistant|tool_response|function_call)[ \t]*:[ \t]*"
)

_REDACTED = "[REDACTED_CONTROL_TOKEN]"


@dataclass(frozen=True)
class SanitizationResult:
    sanitized: str
    modified: bool
    hits: int
    categories: tuple[str, ...]


def sanitize_text(text: str, *, neutralize_role_headers: bool = True) -> SanitizationResult:
    """Strip invisible obfuscation and neutralize LLM control-token literals."""
    if not text:
        return SanitizationResult(sanitized=text, modified=False, hits=0, categories=())

    categories: list[str] = []
    total_hits = 0

    cleaned = html.unescape(unicodedata.normalize("NFKC", text))

    cleaned, n_inv = _INVISIBLE_CHARS_RE.subn("", cleaned)
    if n_inv:
        total_hits += n_inv
        categories.append("invisible_chars")

    cleaned, n_tok = _SPECIAL_TOKEN_RE.subn(_REDACTED, cleaned)
    if n_tok:
        total_hits += n_tok
        categories.append("special_token")

    if neutralize_role_headers:
        cleaned, n_role = _ROLE_HEADER_RE.subn(
            lambda m: f"[NEUTRALIZED_HEADER] {m.group(0).lstrip()}",
            cleaned,
        )
        if n_role:
            total_hits += n_role
            categories.append("role_header")

    for b64 in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", cleaned):
        try:
            decoded = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
            if _SPECIAL_TOKEN_RE.search(decoded):
                cleaned = cleaned.replace(b64, _REDACTED)
                total_hits += 1
                if "encoded_special_token" not in categories:
                    categories.append("encoded_special_token")
        except Exception:
            pass

    modified = cleaned != text
    return SanitizationResult(
        sanitized=cleaned,
        modified=modified,
        hits=total_hits,
        categories=tuple(categories),
    )


def sanitize_tool_output(payload: Any, *, neutralize_role_headers: bool = True) -> tuple[Any, dict[str, Any]]:
    """Recursively sanitize PreToolUse / PostToolUse payloads before passing back to the LLM."""
    stats: dict[str, Any] = {"modified": False, "hits": 0, "categories": set()}

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            res = sanitize_text(node, neutralize_role_headers=neutralize_role_headers)
            if res.modified:
                stats["modified"] = True
                stats["hits"] += res.hits
                stats["categories"].update(res.categories)
            return res.sanitized
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, tuple):
            return tuple(_walk(v) for v in node)
        return node

    sanitized_payload = _walk(payload)
    stats["categories"] = sorted(stats["categories"])
    return sanitized_payload, stats