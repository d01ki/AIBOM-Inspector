"""Recognize credentials in source text, and remove them from evidence.

One definition for every caller: what counts as a secret and what must never
reach a report are the same question, and two lists would drift apart.
"""

from __future__ import annotations

import re

#: Credentials recognizable from their own shape, whatever they are assigned to.
PROVIDER_KEY = re.compile(
    r"""(?<![A-Za-z0-9])(?:
        sk-(?:ant|proj|svcacct|admin|or)-[A-Za-z0-9_-]{16,}   # Anthropic, OpenAI, OpenRouter
      | sk-[A-Za-z0-9]{20,}                                   # OpenAI (legacy)
      | hf_[A-Za-z0-9]{30,}                                   # Hugging Face
      | gsk_[A-Za-z0-9]{40,}                                  # Groq
      | AIza[A-Za-z0-9_-]{35}                                 # Google
      | (?:AKIA|ASIA)[A-Z0-9]{16}                             # AWS access key id
      | gh[pousr]_[A-Za-z0-9]{36,}                            # GitHub
      | github_pat_[A-Za-z0-9_]{40,}
    )(?![A-Za-z0-9])""",
    re.VERBOSE,
)

_NAME = r"(?:api[_-]?key|secret(?:[_-]key)?|token|password|access[_-]?key)"
_BARE_NAME = re.compile(_NAME, re.IGNORECASE)
# `OPENAI_API_KEY`, `db_password`, `authToken`: the word that matters comes
# last. `OPENAI_API_KEY_NAME` and `max_tokens` hold something else.
_SECRET_NAME = re.compile(
    rf"(?:[A-Za-z0-9]+[_-])*(?i:{_NAME})"
    r"|[a-z][A-Za-z0-9]*(?:ApiKey|Secret|Token|Password|AccessKey)"
)
# Tokenizer and pagination vocabulary, and flows named after what they act on.
_NOT_SECRET_PREFIX = re.compile(
    r"(?i)(?:^|[_-])(?:eos|bos|pad|unk|sep|cls|mask|stop|start|end|special|image|audio|next|prev"
    r"|previous|page|continuation|reset|forgot|forget|change|update|confirm|show|hide|csrf)"
    r"[_-]?token$|(?i:^(?:reset|forgot|forget|change|update|confirm|show|hide)[_-]?password$)"
)
_PLACEHOLDER = re.compile(
    r"(?i)(os\.environ|getenv|your[_-]|<[^>]+>|\{\{|\$\{|xxx+|changeme|example|placeholder|required|dummy|\.\.\.)"
)
# `NAME = "value"`, `"name": "value"`, `name: Type = "value"`, `env["NAME"] = "value"`
_ASSIGNMENT = re.compile(
    r"""(?<![A-Za-z0-9_-])(?P<quote>['"]?)(?P<name>[A-Za-z][A-Za-z0-9_-]*)['"]?\s*\]?\s*"""
    r"""(?::\s*[\w.|\[\] ]{1,40}\s*)?(?::=|=>|[:=])\s*[rbuRBU]{0,2}(?P<open>['"`])"""
    r"""(?P<value>[^'"`]+)['"`]"""
)
# Wider than PROVIDER_KEY on purpose: a report may lose a harmless word, but it
# must not carry a key whose exact format is unknown.
_KEY_LIKE = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{12,}")


def provider_keys(text: str) -> list[str]:
    """Provider credentials written out in ``text``."""
    return [
        match.group(0)
        for match in PROVIDER_KEY.finditer(text)
        if not is_placeholder(match.group(0))
    ]


def is_provider_key(text: str) -> bool:
    """Whether ``text`` is a provider credential, not a text that quotes one."""
    value = re.sub(r"^(?:Bearer|token)\s+", "", text.strip(), flags=re.IGNORECASE)
    return PROVIDER_KEY.fullmatch(value) is not None and not is_placeholder(value)


def is_placeholder(value: str) -> bool:
    """An environment lookup, a template, or text telling the reader to fill it in."""
    return _PLACEHOLDER.search(value) is not None


def is_secret_name(name: str) -> bool:
    return (
        _SECRET_NAME.fullmatch(name) is not None and _NOT_SECRET_PREFIX.search(name) is None
    )


def is_secret_literal(name: str, value: str, *, key: bool = False) -> bool:
    """Whether ``value`` assigned to ``name`` looks like a real credential.

    ``key`` marks an entry of a mapping (``{"password": "..."}``), a shape
    interface texts and schemas share with credentials.
    """
    text = value.strip()
    if len(text) < 8 or is_placeholder(text) or not is_secret_name(name):
        return False
    if any(character.isspace() for character in text) or text.startswith(("/", "http", "[", "<")):
        return False  # prose, a path or URL, or a special token
    if text.isalpha() and (key or _BARE_NAME.fullmatch(name) is None):
        return False  # one word: a label, not a generated value
    # The name of another variable or setting (`"HF_TOKEN"`, `"speech_token"`) is
    # a reference, not a value.
    return re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]+(?:_[a-z]+)+", text) is None


def has_secret_assignment(line: str) -> bool:
    """Whether a source line gives a credential-named thing a literal value."""
    return any(
        is_secret_literal(
            match.group("name"), match.group("value"), key=bool(match.group("quote"))
        )
        for match in _ASSIGNMENT.finditer(line)
    )


def redact(text: str) -> str:
    """Remove credential values.  Errs toward removing: a name is enough."""

    def value(match: re.Match[str]) -> str:
        if not is_secret_name(match.group("name")):
            return match.group(0)
        start = match.start("value") - match.start()
        whole = match.group(0)
        return whole[:start] + "<redacted>" + whole[start + len(match.group("value")) :]

    masked = _KEY_LIKE.sub("<redacted>", PROVIDER_KEY.sub("<redacted>", text))
    return _ASSIGNMENT.sub(value, masked)
