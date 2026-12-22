import hashlib
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security import (
    audit_password,
    check_hibp,
    detect_patterns,
    generate_passphrase,
    generate_password,
    shannon_entropy,
)


def test_entropy_math() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("ab") == pytest.approx(2)
    assert shannon_entropy("abcd") == pytest.approx(8)


def test_detects_expected_patterns() -> None:
    codes = {finding.code for finding in detect_patterns("Qwerty111123452024password")}
    assert {"repeated", "keyboard", "common", "digits", "year"} <= codes


def test_hibp_sends_only_hash_prefix_and_matches_locally() -> None:
    password = "correct horse battery staple"
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    response = httpx.Response(
        200,
        request=httpx.Request("GET", "https://pwnedpasswords.com"),
        text=f"{digest[5:]}:42\n" + "0" * 35 + ":1\n",
    )
    client = AsyncMock()
    client.get.return_value = response
    count = __import__("asyncio").run(check_hibp(password, client))
    client.get.assert_awaited_once_with(f"https://api.pwnedpasswords.com/range/{digest[:5]}")
    assert count == 42
    assert password not in client.get.await_args.args[0]


@pytest.mark.asyncio
async def test_hibp_clean_and_network_error() -> None:
    client = AsyncMock()
    client.get.return_value = httpx.Response(
        200,
        request=httpx.Request("GET", "https://pwnedpasswords.com"),
        text="A" * 35 + ":3\n",
    )
    assert await check_hibp("different", client) == 0

    with patch("app.security.check_hibp", new=AsyncMock(side_effect=httpx.TimeoutException("offline"))):
        result = await audit_password("some unique password")
    assert result.breach_status == "unavailable"
    assert result.breached is None


def test_generators_constraints() -> None:
    password = generate_password(32)
    assert len(password) == 32
    assert any(c.islower() for c in password) and any(c.isupper() for c in password)
    phrase = generate_passphrase(5)
    assert len(phrase.split("-")) == 5
    with pytest.raises(ValueError):
        generate_password(10)


def test_api_home_audit_and_generator() -> None:
    client = TestClient(app)
    assert client.get("/").status_code == 200
    assert "SentinelPass" in client.get("/").text
    with patch("app.main.audit_password", new=AsyncMock(return_value={
        "score": 2, "strength": "Fair", "entropy_bits": 42.0, "length": 8,
        "crack_time_offline": "less than a second", "crack_time_online": "1 minute",
        "character_sets": ["lowercase"], "patterns": [], "breached": False,
        "breach_count": 0, "breach_status": "checked", "recommendations": [],
    })):
        response = client.post("/api/audit", json={"password": "long-enough"})
    assert response.status_code == 200
    assert response.json()["strength"] == "Fair"
    assert client.post("/api/audit", json={"password": "x" * 129}).status_code == 422
    generated = client.get("/api/generate?kind=password&length=24")
    assert generated.status_code == 200 and len(generated.json()["value"]) == 24
