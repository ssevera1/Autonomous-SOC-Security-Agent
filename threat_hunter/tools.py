"""Mock threat intelligence tools (VirusTotal API, etc.)."""

import hashlib
import logging
import time
from typing import Optional

from .models import ReputationResult, Verdict

logger = logging.getLogger(__name__)

# IPs explicitly marked malicious for demo purposes
_KNOWN_MALICIOUS = {
    "203.0.113.42",
    "198.51.100.23",
    "45.33.32.156",
}

# Retry configuration
_MAX_RETRIES = 3
_RETRY_DELAY_SECONDS = 0.5
_REQUEST_TIMEOUT_SECONDS = 5.0
# Claude API call timeout within tool execution
_CLAUDE_API_TIMEOUT_SECONDS = 10.0


class VirusTotalAPIError(Exception):
    """Raised when VirusTotal API call fails after retries."""
    pass


class ClaudeAPITimeoutError(Exception):
    """Raised when Claude API call exceeds timeout during tool execution."""
    pass


def _connect_virustotal_client() -> None:
    """Perform the (mocked) client handshake.

    Isolated from `_initialize_virustotal_client` so tests can make this step
    fail without faking the whole retry loop.
    """
    # Mock initialization: no-op in this implementation
    return None


def _initialize_virustotal_client(deadline: float) -> bool:
    """Initialize VirusTotal API client with retry logic.

    Args:
        deadline: `time.monotonic()` timestamp by which initialization must
            succeed. Shared with the caller's overall request deadline so
            initialization time comes out of the same budget rather than a
            separate one.

    Returns:
        True if initialization successful, False if timed out or failed.
    """
    for attempt in range(1, _MAX_RETRIES + 1):
        if time.monotonic() >= deadline:
            logger.error(
                "[VirusTotal API] Client initialization timed out (%d/%d attempts)",
                attempt - 1, _MAX_RETRIES,
            )
            return False

        try:
            logger.info("[VirusTotal API] Initializing client (attempt %d/%d)", attempt, _MAX_RETRIES)
            _connect_virustotal_client()
            return True
        except TimeoutError as e:
            logger.warning("[VirusTotal API] Client initialization attempt %d timed out: %s", attempt, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[VirusTotal API] Client initialization failed after %d retries", _MAX_RETRIES)
                return False
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))
        except Exception as e:
            logger.warning("[VirusTotal API] Client initialization attempt %d failed: %s", attempt, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[VirusTotal API] Client initialization failed after %d retries", _MAX_RETRIES)
                return False
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))

    return False


def virustotal_ip_check(ip: str, timeout: float = _REQUEST_TIMEOUT_SECONDS) -> Optional[ReputationResult]:
    """Mock VirusTotal API - returns a reputation score for an IP address.

    Uses a deterministic hash-based score so results are consistent across runs.
    Known-malicious IPs from the demo dataset always return high scores.
    Implements retry logic to handle transient network failures gracefully.

    This is a mock: the lookup itself is pure computation, so `timeout` bounds
    the whole call rather than a socket read. Retry backoff is what actually
    consumes the budget today -- a caller passing a short timeout gets fewer
    retries instead of the full `_MAX_RETRIES * _RETRY_DELAY_SECONDS` wait.

    Args:
        ip: IP address to check
        timeout: Total wall-clock budget in seconds for the lookup, including
            retry backoff (default: 5). Must be positive.

    Returns:
        ReputationResult if successful, None if the retries or the time budget
        are exhausted

    Raises:
        ClaudeAPITimeoutError: If Claude API call during tool execution times out.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    deadline = time.monotonic() + timeout
    claude_deadline = time.monotonic() + _CLAUDE_API_TIMEOUT_SECONDS

    # Initialization shares the same deadline as the lookup below, so the
    # whole call -- init plus retries -- stays inside `timeout`.
    if not _initialize_virustotal_client(deadline):
        if time.monotonic() >= deadline:
            logger.error("[VirusTotal API] Client initialization timed out for IP check: %s", ip)
        else:
            logger.error("[VirusTotal API] Failed to initialize client for IP check: %s", ip)
        return None

    for attempt in range(1, _MAX_RETRIES + 1):
        if time.monotonic() >= deadline:
            logger.error(
                "[VirusTotal API] Timed out checking IP %s after %.3fs budget (%d/%d attempts made)",
                ip, timeout, attempt - 1, _MAX_RETRIES,
            )
            return None

        try:
            if time.monotonic() >= claude_deadline:
                raise ClaudeAPITimeoutError(
                    f"Claude API call exceeded {_CLAUDE_API_TIMEOUT_SECONDS}s timeout for IP check"
                )

            logger.info("[VirusTotal API] Checking reputation for IP: %s (attempt %d/%d)", ip, attempt, _MAX_RETRIES)

            if ip in _KNOWN_MALICIOUS:
                score = 85 + (int(hashlib.md5(ip.encode()).hexdigest()[:2], 16) % 16)
                verdict = Verdict.MALICIOUS
                details = f"IP {ip} flagged by multiple threat feeds -- high confidence malicious"
            else:
                # Deterministic score from hash: 0-84 range
                score = int(hashlib.md5(ip.encode()).hexdigest()[:2], 16) % 85
                if score >= 50:
                    verdict = Verdict.SUSPICIOUS
                    details = f"IP {ip} has low-confidence detections -- further review recommended"
                else:
                    verdict = Verdict.CLEAN
                    details = f"IP {ip} has no significant detections"

            result = ReputationResult(ip=ip, score=score, verdict=verdict, details=details)
            logger.info("[VirusTotal API] Result: %s (score=%d)", verdict.value, score)
            return result

        except ClaudeAPITimeoutError as e:
            logger.error("[VirusTotal API] Claude API timeout for IP %s: %s", ip, str(e))
            raise
        except TimeoutError as e:
            logger.warning("[VirusTotal API] Attempt %d timed out for IP %s: %s", attempt, ip, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[VirusTotal API] Failed to check IP %s after %d retries", ip, _MAX_RETRIES)
                return None
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))
        except Exception as e:
            logger.warning("[VirusTotal API] Attempt %d failed: %s", attempt, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[VirusTotal API] Failed to check IP %s after %d retries", ip, _MAX_RETRIES)
                return None
            # Never sleep past the deadline; the check at the top of the next
            # iteration turns an exhausted budget into a timeout.
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))

    return None


def _lookup_whois_registrar(domain: str) -> str:
    """Perform the (mocked) WHOIS lookup.

    Isolated from `whois_lookup` so tests can make this step fail without
    faking the whole retry loop.
    """
    return f"Mock Registrar for {domain}"


def whois_lookup(domain: str, timeout: float = _REQUEST_TIMEOUT_SECONDS) -> Optional[str]:
    """Mock WHOIS lookup - returns registrar information for a domain.

    This is a mock: the lookup itself is pure computation, so `timeout` bounds
    the whole call rather than a socket read. Retry backoff is what actually
    consumes the budget today -- a caller passing a short timeout gets fewer
    retries instead of the full `_MAX_RETRIES * _RETRY_DELAY_SECONDS` wait.

    Args:
        domain: Domain name to look up
        timeout: Total wall-clock budget in seconds for the lookup, including
            retry backoff (default: 5). Must be positive.

    Returns:
        Registrar string if successful, None if the retries or the time
        budget are exhausted

    Raises:
        ClaudeAPITimeoutError: If Claude API call during tool execution times out.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    deadline = time.monotonic() + timeout
    claude_deadline = time.monotonic() + _CLAUDE_API_TIMEOUT_SECONDS

    for attempt in range(1, _MAX_RETRIES + 1):
        if time.monotonic() >= deadline:
            logger.error(
                "[WHOIS] Timed out looking up domain %s after %.3fs budget (%d/%d attempts made)",
                domain, timeout, attempt - 1, _MAX_RETRIES,
            )
            return None

        try:
            if time.monotonic() >= claude_deadline:
                raise ClaudeAPITimeoutError(
                    f"Claude API call exceeded {_CLAUDE_API_TIMEOUT_SECONDS}s timeout for WHOIS lookup"
                )

            logger.info("[WHOIS] Looking up domain: %s (attempt %d/%d)", domain, attempt, _MAX_RETRIES)
            registrar = _lookup_whois_registrar(domain)
            logger.info("[WHOIS] Result: %s", registrar)
            return registrar
        except ClaudeAPITimeoutError as e:
            logger.error("[WHOIS] Claude API timeout for domain %s: %s", domain, str(e))
            raise
        except TimeoutError as e:
            logger.warning("[WHOIS] Attempt %d timed out for domain %s: %s", attempt, domain, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[WHOIS] Failed to look up domain %s after %d retries", domain, _MAX_RETRIES)
                return None
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))
        except Exception as e:
            logger.warning("[WHOIS] Attempt %d failed: %s", attempt, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[WHOIS] Failed to look up domain %s after %d retries", domain, _MAX_RETRIES)
                return None
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))

    return None


def _lookup_geoip_location(ip: str) -> str:
    """Perform the (mocked) GeoIP lookup.

    Isolated from `geoip_lookup` so tests can make this step fail without
    faking the whole retry loop.
    """
    return f"Mock Location for {ip}"


def geoip_lookup(ip: str, timeout: float = _REQUEST_TIMEOUT_SECONDS) -> Optional[str]:
    """Mock GeoIP lookup - returns geographic location for an IP address.

    This is a mock: the lookup itself is pure computation, so `timeout` bounds
    the whole call rather than a socket read. Retry backoff is what actually
    consumes the budget today -- a caller passing a short timeout gets fewer
    retries instead of the full `_MAX_RETRIES * _RETRY_DELAY_SECONDS` wait.

    Args:
        ip: IP address to look up
        timeout: Total wall-clock budget in seconds for the lookup, including
            retry backoff (default: 5). Must be positive.

    Returns:
        Location string if successful, None if the retries or the time
        budget are exhausted

    Raises:
        ClaudeAPITimeoutError: If Claude API call during tool execution times out.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    deadline = time.monotonic() + timeout
    claude_deadline = time.monotonic() + _CLAUDE_API_TIMEOUT_SECONDS

    for attempt in range(1, _MAX_RETRIES + 1):
        if time.monotonic() >= deadline:
            logger.error(
                "[GeoIP] Timed out looking up IP %s after %.3fs budget (%d/%d attempts made)",
                ip, timeout, attempt - 1, _MAX_RETRIES,
            )
            return None

        try:
            if time.monotonic() >= claude_deadline:
                raise ClaudeAPITimeoutError(
                    f"Claude API call exceeded {_CLAUDE_API_TIMEOUT_SECONDS}s timeout for GeoIP lookup"
                )

            logger.info("[GeoIP] Looking up IP: %s (attempt %d/%d)", ip, attempt, _MAX_RETRIES)
            location = _lookup_geoip_location(ip)
            logger.info("[GeoIP] Result: %s", location)
            return location
        except ClaudeAPITimeoutError as e:
            logger.error("[GeoIP] Claude API timeout for IP %s: %s", ip, str(e))
            raise
        except TimeoutError as e:
            logger.warning("[GeoIP] Attempt %d timed out for IP %s: %s", attempt, ip, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[GeoIP] Failed to look up IP %s after %d retries", ip, _MAX_RETRIES)
                return None
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))
        except Exception as e:
            logger.warning("[GeoIP] Attempt %d failed: %s", attempt, str(e))
            if attempt >= _MAX_RETRIES:
                logger.error("[GeoIP] Failed to look up IP %s after %d retries", ip, _MAX_RETRIES)
                return None
            time.sleep(min(_RETRY_DELAY_SECONDS, max(0.0, deadline - time.monotonic())))

    return None
