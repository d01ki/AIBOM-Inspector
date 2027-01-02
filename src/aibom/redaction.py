"""What may leave the scanner.  One set of rules for every output.

Evidence exists to point at a place and to show which pattern matched there.
It is not a copy of the source: credentials are removed, and so is prose, since
a quoted system prompt is as confidential as the file it is in.  The models of
evidence and components apply these rules when they are created, so that an
output added later cannot forget to.

The rules err toward removing.  What is left out can be read at ``file:line``.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from aibom.credentials import is_secret_name, redact

REDACTED = "<redacted>"
OMITTED = "<text omitted>"
#: Longer evidence is cut. The patterns below are not linear in their input, and
#: a scanned repository decides how long its lines are.
MAX_SNIPPET = 400

# ── credentials ──────────────────────────────────────────────────────────────

_SCHEME = r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://"
# The password may hold any character but the ones that end the authority.
_USERINFO = re.compile(rf"(?P<scheme>{_SCHEME})[^\s/?#'\"`<>]*@")
# A snippet can be cut off before the `@`. `host:8443` is not a password.
_CUT_USERINFO = re.compile(
    rf"(?P<scheme>{_SCHEME})[^\s/?#'\"`<>:@\[\]]+:(?!\d+$)[^\s/?#'\"`<>@\]]+$"
)
# The first characters of a key whose rest is cut off
_CUT_KEY = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-|hf_|gsk_|AIza|AKIA|ASIA|gh[pousr]_|github_pat_)"
    r"(?=[A-Za-z0-9_-]*[A-Z0-9])[A-Za-z0-9_-]+$"
)
_QUERY_VALUE = re.compile(r"(?P<name>[?&][A-Za-z0-9_.-]+)=(?P<value>[^&#\s'\"`<>]+)")
_QUERY_SECRET = re.compile(
    r"(?i)(key|token|secret|password|passwd|pwd|auth|sig|signature|credential|code|session)$"
)
_HTTP_URL = re.compile(r"(?i)https?://[^'\"`\s)<>]+")
_PRIVATE_KEY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*", re.DOTALL)
_JWT = re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){0,2}")
_AUTHORIZATION = re.compile(
    r"(?i)(?P<scheme>(?<![A-Za-z])(?:bearer|basic)\s+)(?P<value>[A-Za-z0-9._~+/=-]{8,})"
)
# `--api-key VALUE`, `--token=VALUE`, and the same as two items of a list
_FLAG = re.compile(
    r"""(?P<flag>--(?P<name>[A-Za-z][A-Za-z0-9-]*)(?:['"]\s*,\s*['"]|=|\s+['"]?))"""
    r"""(?P<value>[^\s'"`<>,]+)"""
)
# `NAME=value` and `name: value` without quotes. A call, a lookup or a number is
# code, not a value.
_UNQUOTED = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<name>[A-Za-z][A-Za-z0-9_-]*)(?P<sep>=|:\s+)"
    r"(?P<value>[^\s'\"`<>()\[\]{},;$.]{8,})(?=$|[\s'\"`,;])"
)
# A quoted value that is cut off before its closing quote
_CUT_QUOTED = re.compile(
    r"""(?<![A-Za-z0-9_-])(?P<name>[A-Za-z][A-Za-z0-9_-]*)(?P<sep>['"]?\s*[:=]\s*['"`])"""
    r"""(?P<value>[^'"`<>]+)$"""
)


def redact_urls(text: str) -> str:
    """Remove credentials from every URL, of any scheme, and keep the rest of it."""
    if "://" not in text:
        return text
    text = _USERINFO.sub(lambda m: m["scheme"], text)
    text = _CUT_USERINFO.sub(lambda m: m["scheme"] + REDACTED, text)
    return _QUERY_VALUE.sub(
        lambda m: f"{m['name']}={REDACTED}" if _QUERY_SECRET.search(m["name"]) else m[0], text
    )


def redact_secrets(text: str) -> str:
    """Remove credential values, whatever form they are written in."""
    text = redact(redact_urls(text))
    text = _CUT_KEY.sub(REDACTED, text)
    text = _PRIVATE_KEY.sub(rf"\1 {REDACTED}", text)
    text = _JWT.sub(REDACTED, text)
    text = _AUTHORIZATION.sub(lambda m: m["scheme"] + REDACTED, text)
    text = _FLAG.sub(
        lambda m: m["flag"] + REDACTED if is_secret_name(m["name"]) else m[0], text
    )
    for pattern in (_UNQUOTED, _CUT_QUOTED):
        text = pattern.sub(
            lambda m: m["name"] + m["sep"] + REDACTED if is_secret_name(m["name"]) else m[0], text
        )
    return text


def safe_endpoint(value: object | None) -> str | None:
    """An HTTP(S) endpoint without credentials, query, or fragment."""
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    if port is not None:
        host = f"{host}:{port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


# ── prose ────────────────────────────────────────────────────────────────────

_TEXT_NAME = (
    r"(?:\w*(?:prompt|instructions?)|system|content|description|backstory|goal|persona|input)"
)
# A literal, also one that is cut off at the end
_LITERAL = re.compile(
    r"(?P<quote>'''|\"\"\"|['\"`])(?P<body>(?:\\.|(?!(?P=quote)).)*)(?P<end>(?P=quote)|$)",
    re.DOTALL,
)
_NAMED_TEXT = re.compile(rf"(?i)(?<![\w-]){_TEXT_NAME}['\"]?\s*[:=]\s*[rbfu]{{0,2}}$")
_NAMED_LINE = re.compile(rf"(?i)^(?P<name>\s*(?:-\s+)?{_TEXT_NAME}\s*:\s+)(?P<body>[^'\"`<].*)$")
_FILE_NAME = re.compile(r"[\w./\\-]+\.[A-Za-z]{1,10}")
_CODE = re.compile(r"[(){}\[\];=]")
_SCRIPT_WITHOUT_SPACES = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0e00-\u0e7f]")
_FUNCTION_WORD = re.compile(
    r"(?i)\b(?:you|your|the|is|are|a|an|and|or|to|of|must|never|always|not|with|as|this|that)\b"
)


def _is_prose(text: str) -> bool:
    # `^3.0.0 || ^4.0.0` has parts, but no words.
    words = [word for word in text.split() if re.search(r"[^\W\d_]{2}", word)]
    return len(words) >= 3 or len(_SCRIPT_WITHOUT_SPACES.findall(text)) >= 6


def redact_snippet(text: str) -> str:
    """Source text as evidence: no credential, and no sentence of a prompt."""
    text = text[:MAX_SNIPPET]
    text = _HTTP_URL.sub(
        lambda m: safe_endpoint(m[0]) or "<redacted-url>", redact_secrets(text)
    )
    if text.startswith("<") and text.endswith(">") and not any(q in text for q in "'\"`"):
        return text  # a description that a detector wrote, not source

    def literal(match: re.Match[str]) -> str:
        body = match["body"]
        named = _NAMED_TEXT.search(text[: match.start()]) is not None
        if _FILE_NAME.fullmatch(body):
            return match[0]  # `prompt="prompts/support.md"` names the text only
        if not body.strip() or not (named or _is_prose(body)):
            return match[0]
        return f"{match['quote']}{OMITTED}{match['end']}"

    kept = _LITERAL.sub(literal, text)
    line = _NAMED_LINE.match(kept)
    if line is not None and not _CODE.search(line["body"]) and _is_prose(line["body"]):
        return line["name"] + OMITTED
    # A line of a prompt file or of a multi-line string, and a comment.
    bare = _LITERAL.sub("", kept).replace(OMITTED, "")
    if len(_SCRIPT_WITHOUT_SPACES.findall(bare)) >= 6 or (
        len(bare.split()) >= 6 and len(_FUNCTION_WORD.findall(bare)) >= 3
    ):
        return OMITTED
    return kept


# ── this machine ─────────────────────────────────────────────────────────────


def target_label(target: str | Path) -> str:
    """What a report calls its target: a URL, or the directory without its parents.

    Where a checkout lies on a disk names a user and a machine, and says
    nothing to the reader of a shared report.
    """
    text = str(target)
    if "://" in text:
        return safe_endpoint(text) or redact_urls(text)
    return Path(text).resolve().name or "/"
