"""Password analysis and privacy-preserving HIBP range lookups."""

from __future__ import annotations

import hashlib
import math
import re
import secrets
from collections import Counter
from typing import Any

import httpx

from app.models import AuditResponse, PatternFinding, Recommendation

HIBP_URL = "https://api.pwnedpasswords.com/range/"
HIBP_TIMEOUT = 3.0
COMMON_SUBSTRINGS = (
    "password", "letmein", "qwerty", "admin", "welcome", "dragon",
    "monkey", "iloveyou", "login", "secret", "abc123", "football",
)
KEYBOARD_WALKS = ("qwerty", "asdf", "zxcv", "12345", "09876", "qaz", "wsx")
WORDLIST = (
    "amber", "anchor", "apricot", "atlas", "bamboo", "beacon", "birch", "cactus",
    "canyon", "cedar", "cobalt", "comet", "coral", "delta", "ember", "falcon",
    "fern", "fjord", "forest", "galaxy", "garden", "glacier", "harbor", "hazel",
    "island", "jasmine", "juniper", "lantern", "lotus", "maple", "meadow", "meteor",
    "midnight", "nectar", "nova", "ocean", "olive", "orbit", "orchid", "otter",
    "pebble", "pepper", "planet", "prairie", "quartz", "river", "rocket", "saffron",
    "silver", "spruce", "summit", "thunder", "velvet", "willow", "wind", "zephyr",
)


def shannon_entropy(password: str) -> float:
    """Return empirical Shannon entropy in bits across the password's symbols."""
    if not password:
        return 0.0
    counts = Counter(password)
    size = len(password)
    return -sum((n / size) * math.log2(n / size) for n in counts.values()) * size


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = ((31557600, "year"), (86400, "day"), (3600, "hour"), (60, "minute"), (1, "second"))
    for size, name in units:
        amount = seconds / size
        if amount >= 1:
            if amount >= 1e12:
                return "effectively never"
            whole = max(1, int(amount))
            return f"{whole:,} {name}{'' if whole == 1 else 's'}"
    return "less than a second"


def crack_time(entropy_bits: float, guesses_per_second: float) -> str:
    """Estimate expected search time (half the keyspace) at a guess rate."""
    if entropy_bits <= 0:
        return "less than a second"
    # Keep the exponent bounded before converting to float.
    exponent = min(entropy_bits - 1, 1023)
    return _format_duration((2.0**exponent) / guesses_per_second)


def detect_patterns(password: str) -> list[PatternFinding]:
    findings: list[PatternFinding] = []
    lowered = password.casefold()
    if re.search(r"(.)\1{2,}", password):
        findings.append(PatternFinding(code="repeated", label="Repeated characters", detail="Three or more identical characters appear in a row."))
    if any(walk in lowered or walk[::-1] in lowered for walk in KEYBOARD_WALKS):
        findings.append(PatternFinding(code="keyboard", label="Keyboard or sequence walk", detail="A predictable keyboard or numeric sequence was found."))
    matches = [word for word in COMMON_SUBSTRINGS if word in lowered]
    if matches:
        findings.append(PatternFinding(code="common", label="Common password text", detail=f"Contains a commonly guessed term: {matches[0]}."))
    if re.search(r"(?:0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432|4321)", password):
        findings.append(PatternFinding(code="digits", label="Sequential digits", detail="A run of consecutive digits is easy to guess."))
    if re.search(r"(?:19|20)\d{2}", password):
        findings.append(PatternFinding(code="year", label="Year pattern", detail="A likely year was found; dates and years are commonly tried."))
    return findings


async def check_hibp(password: str, client: Any | None = None) -> int:
    """Return breach count using HIBP k-anonymity; only the SHA-1 prefix leaves here.

    Raises httpx.HTTPError (or timeout) so the caller can distinguish unavailable
    service from a clean result. A caller-supplied client is useful for tests.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # nosec: HIBP protocol requires SHA-1
    prefix, suffix = digest[:5], digest[5:]
    if client is None:
        async with httpx.AsyncClient(timeout=HIBP_TIMEOUT, headers={"Add-Padding": "true", "User-Agent": "SentinelPass/1.0"}) as session:
            response = await session.get(f"{HIBP_URL}{prefix}")
            response.raise_for_status()
            return _find_suffix(response.text, suffix)
    response = await client.get(f"{HIBP_URL}{prefix}")
    response.raise_for_status()
    return _find_suffix(response.text, suffix)


def _find_suffix(body: str, expected: str) -> int:
    for line in body.splitlines():
        parts = line.strip().split(":", 1)
        if len(parts) == 2 and secrets.compare_digest(parts[0].upper(), expected):
            try:
                return max(0, int(parts[1]))
            except ValueError:
                continue
    return 0


def recommendations(password: str, patterns: list[PatternFinding], breached: bool | None) -> list[Recommendation]:
    items: list[Recommendation] = []
    if breached:
        items.append(Recommendation(priority="high", title="Replace this password now", detail="It appears in known breach data. Change it anywhere it was reused and enable MFA."))
    if len(password) < 14:
        items.append(Recommendation(priority="high" if len(password) < 8 else "medium", title="Use a longer password", detail="Aim for at least 14 characters, or use a randomly generated passphrase."))
    if patterns:
        items.append(Recommendation(priority="medium", title="Remove predictable patterns", detail="Avoid keyboard walks, repeated characters, common words, and dates."))
    if not breached and breached is not None and not items:
        items.append(Recommendation(priority="low", title="Use a unique password", detail="Store a unique password in a reputable password manager and enable MFA."))
    if breached is None:
        items.append(Recommendation(priority="medium", title="Retry the breach check", detail="The breach service could not be reached; avoid treating this result as a clean bill of health."))
    return items


def _sets(password: str) -> tuple[list[str], int]:
    categories = (("lowercase", r"[a-z]"), ("uppercase", r"[A-Z]"), ("digits", r"\d"), ("symbols", r"[^A-Za-z0-9]"))
    selected = [name for name, pattern in categories if re.search(pattern, password)]
    pool = sum(size for name, size in (("lowercase", 26), ("uppercase", 26), ("digits", 10), ("symbols", 33)) if name in selected)
    return selected, pool


async def audit_password(password: str) -> AuditResponse:
    patterns = detect_patterns(password)
    charset, pool = _sets(password)
    model_entropy = len(password) * math.log2(pool) if pool else 0.0
    entropy = min(shannon_entropy(password), model_entropy) if password else 0.0
    try:
        count = await check_hibp(password) if password else 0
        status = "checked" if password else "skipped"
        breached: bool | None = bool(count) if password else False
        breach_count: int | None = count if password else 0
    except (httpx.HTTPError, TimeoutError, OSError):
        status, breached, breach_count = "unavailable", None, None
    effective_entropy = 0.0 if breached else entropy
    score = 0 if breached else min(4, max(0, int(effective_entropy // 20)))
    labels = ("Very weak", "Weak", "Fair", "Strong", "Very strong")
    return AuditResponse(
        score=score, strength=labels[score], entropy_bits=round(entropy, 2), length=len(password),
        crack_time_offline=crack_time(effective_entropy, 1e11),
        crack_time_online=crack_time(effective_entropy, 100), character_sets=charset,
        patterns=patterns, breached=breached, breach_count=breach_count, breach_status=status,
        recommendations=recommendations(password, patterns, breached),
    )


def generate_password(length: int = 20) -> str:
    """Create a cryptographically random password with mixed character classes."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%&*+-_?"
    if not 12 <= length <= 128:
        raise ValueError("length must be between 12 and 128")
    required = [secrets.choice("abcdefghjkmnpqrstuvwxyz"), secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ"), secrets.choice("23456789"), secrets.choice("!@#$%&*+-_?")]
    required.extend(secrets.choice(alphabet) for _ in range(length - len(required)))
    secrets.SystemRandom().shuffle(required)
    return "".join(required)


def generate_passphrase(words: int = 4) -> str:
    if not 3 <= words <= 8:
        raise ValueError("words must be between 3 and 8")
    return "-".join(secrets.choice(WORDLIST) for _ in range(words))
