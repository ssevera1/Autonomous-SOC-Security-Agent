"""Regression tests for `except TimeoutError` in `threat_hunter.tools`.

A prior version of this module defined its own `TimeoutError` subclassing
`Exception`, shadowing the builtin. Since the mocked lookups (and any real
socket/OS timeout) raise the *builtin* `TimeoutError`, the shadowing class
made every `except TimeoutError` clause in this module blind to genuine
timeouts: they fell through to the generic `except Exception` branch and
were logged as a plain transient failure instead of a timeout. This is the
same bug `tests/test_agent_timeout.py` pins for `agent.py`.
"""

import logging
import time

import pytest

from threat_hunter import tools


@pytest.fixture
def timing_out_whois(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    attempts: list[int] = []

    def boom(domain: str) -> str:
        attempts.append(1)
        raise TimeoutError("simulated socket read timeout")

    monkeypatch.setattr(tools, "_lookup_whois_registrar", boom)
    return attempts


@pytest.fixture
def timing_out_geoip(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    attempts: list[int] = []

    def boom(ip: str) -> str:
        attempts.append(1)
        raise TimeoutError("simulated socket read timeout")

    monkeypatch.setattr(tools, "_lookup_geoip_location", boom)
    return attempts


@pytest.fixture
def timing_out_connect(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    attempts: list[int] = []

    def boom() -> None:
        attempts.append(1)
        raise TimeoutError("simulated socket read timeout")

    monkeypatch.setattr(tools, "_connect_virustotal_client", boom)
    return attempts


def test_whois_builtin_timeout_is_caught_by_the_timeout_branch(
    timing_out_whois: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A real `TimeoutError` must take the timeout branch, not the generic one.

    With a generous budget the timeout branch must also keep retrying --
    exhausting every attempt -- rather than giving up after the first timeout.
    """
    monkeypatch.setattr(tools.time, "sleep", lambda _seconds: None)
    caplog.set_level(logging.WARNING, logger="threat_hunter.tools")

    result = tools.whois_lookup("example.com", timeout=30)

    assert result is None
    assert len(timing_out_whois) == tools._MAX_RETRIES, (
        "a timeout abandoned the lookup instead of using the retry budget"
    )
    assert any("timed out for domain" in r.getMessage() for r in caplog.records)
    assert not any("Attempt" in r.getMessage() and "failed" in r.getMessage() for r in caplog.records)


def test_geoip_builtin_timeout_is_caught_by_the_timeout_branch(
    timing_out_geoip: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(tools.time, "sleep", lambda _seconds: None)
    caplog.set_level(logging.WARNING, logger="threat_hunter.tools")

    result = tools.geoip_lookup("8.8.8.8", timeout=30)

    assert result is None
    assert len(timing_out_geoip) == tools._MAX_RETRIES, (
        "a timeout abandoned the lookup instead of using the retry budget"
    )
    assert any("timed out for IP" in r.getMessage() for r in caplog.records)
    assert not any("Attempt" in r.getMessage() and "failed" in r.getMessage() for r in caplog.records)


def test_virustotal_lookup_builtin_timeout_is_caught_by_the_timeout_branch(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    attempts: list[int] = []

    def boom(**kwargs: object) -> None:
        attempts.append(1)
        raise TimeoutError("simulated socket read timeout")

    monkeypatch.setattr(tools, "ReputationResult", boom)
    monkeypatch.setattr(tools.time, "sleep", lambda _seconds: None)
    caplog.set_level(logging.WARNING, logger="threat_hunter.tools")

    result = tools.virustotal_ip_check("203.0.113.42", timeout=30)

    assert result is None
    assert len(attempts) == tools._MAX_RETRIES, (
        "a timeout abandoned the lookup instead of using the retry budget"
    )
    assert any("timed out for IP" in r.getMessage() for r in caplog.records)
    assert not any("Attempt" in r.getMessage() and "failed" in r.getMessage() for r in caplog.records)


def test_virustotal_client_init_builtin_timeout_is_caught_by_the_timeout_branch(
    timing_out_connect: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(tools.time, "sleep", lambda _seconds: None)
    caplog.set_level(logging.WARNING, logger="threat_hunter.tools")

    result = tools.virustotal_ip_check("203.0.113.42", timeout=30)

    assert result is None
    assert len(timing_out_connect) == tools._MAX_RETRIES, (
        "a timeout abandoned client initialization instead of using the retry budget"
    )
    assert any("initialization attempt" in r.getMessage() and "timed out" in r.getMessage() for r in caplog.records)


def test_whois_builtin_timeout_still_respects_a_short_budget(
    timing_out_whois: list[int],
) -> None:
    """The timeout branch must still cut retries short under a tiny budget,
    same as the generic failure branch does."""
    budget = 0.05

    started = time.monotonic()
    result = tools.whois_lookup("example.com", timeout=budget)
    elapsed = time.monotonic() - started

    assert result is None
    assert len(timing_out_whois) < tools._MAX_RETRIES, "budget was ignored; all retries ran"
    assert elapsed < (tools._MAX_RETRIES - 1) * tools._RETRY_DELAY_SECONDS
