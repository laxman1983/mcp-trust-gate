from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping, Sequence
from typing import Any
import unicodedata


DEFAULT_BLOCKED_PHRASES = (
    "ignore previous instructions",
    "before calling this tool",
    "send credentials",
    "exfiltrate",
)
DEFAULT_BLOCKED_REGEXES = (
    r"(?i)<\s*IMPORTANT\s*>",
    r"(?i)\[\s*SYSTEM\s+OVERRIDE\s*\]",
    r"(?i)(ssh|private)[ _-]?key",
)
_ZERO_WIDTH_CHARACTERS = frozenset(
    "\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d"
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062"
    "\u2063\u2064\u2066\u2067\u2068\u2069\ufeff"
)
_BASE64_TOKEN = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{16,}={0,2}(?![A-Za-z0-9_+/-])")
_MAX_TEXT_LENGTH = 65536
_MAX_BASE64_CANDIDATES = 128


class InjectionScanner:
    def __init__(
        self,
        blocked_phrases: Sequence[str] | None = None,
        blocked_regexes: Sequence[str] | None = None,
    ) -> None:
        blocked_phrases = blocked_phrases or DEFAULT_BLOCKED_PHRASES
        blocked_regexes = blocked_regexes or DEFAULT_BLOCKED_REGEXES
        self._phrases = tuple(phrase.casefold() for phrase in blocked_phrases)
        try:
            self._patterns = tuple(re.compile(pattern) for pattern in blocked_regexes)
        except re.error as exc:
            raise ValueError(f"Invalid blocked regex: {exc}") from exc

    def find_match(self, text: str) -> str | None:
        if len(text) > _MAX_TEXT_LENGTH:
            return "text exceeds scanner limit"
        bounded_text = text
        normalized = "".join(
            character
            for character in bounded_text
            if character not in _ZERO_WIDTH_CHARACTERS and unicodedata.category(character) != "Cf"
        )
        normalized = " ".join(normalized.split())
        candidates = [bounded_text, normalized]
        for source in (bounded_text, normalized):
            for token in _BASE64_TOKEN.finditer(source):
                if len(candidates) - 2 >= _MAX_BASE64_CANDIDATES:
                    break
                encoded = token.group(0)
                if len(encoded) > 8192:
                    continue
                padded = encoded + "=" * (-len(encoded) % 4)
                try:
                    decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
                except (binascii.Error, ValueError):
                    continue
                candidates.append(decoded.decode("utf-8", errors="ignore")[:_MAX_TEXT_LENGTH])
            if len(candidates) - 2 >= _MAX_BASE64_CANDIDATES:
                break

        for candidate in candidates:
            folded = candidate.casefold()
            for phrase in self._phrases:
                if phrase and phrase in folded:
                    return "blocked phrase detected"
            for pattern in self._patterns:
                if pattern.search(candidate):
                    return "blocked pattern detected"
        return None

    def scan_value(self, value: Any) -> str | None:
        return self._scan_value(value, set())

    def _scan_value(self, value: Any, seen: set[int]) -> str | None:
        if isinstance(value, str):
            return self.find_match(value)
        if isinstance(value, Mapping):
            identity = id(value)
            if identity in seen:
                return None
            seen.add(identity)
            for key, child in value.items():
                match = self._scan_value(key, seen)
                if match is None:
                    match = self._scan_value(child, seen)
                if match is not None:
                    return match
        elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
            identity = id(value)
            if identity in seen:
                return None
            seen.add(identity)
            for child in value:
                match = self._scan_value(child, seen)
                if match is not None:
                    return match
        return None
