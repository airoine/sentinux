"""Strict multi-layer AI Privacy Guard (DLP scrubber + entropy check + fail-closed verifier).

Guarantees that passwords, API keys, private keys, tokens, DB credentials, /etc/shadow hashes,
SSH keys, emails, MAC/IP addresses, home paths, and high-entropy secrets are redacted BEFORE
any payload leaves the machine toward an AI provider.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


class AIPrivacyBlockError(RuntimeError):
    """Raised when the fail-closed privacy verifier detects an unredacted secret before sending."""


@dataclass
class ScrubReport:
    scrubbed_text: str
    redactions_by_category: dict[str, int] = field(default_factory=dict)
    blocked: bool = False
    block_reason: str | None = None

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_category.values())


# Ordered from most specific/multi-line to general patterns
SCRUB_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_keys",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "private_keys",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY_HEADER]",
    ),
    (
        "shadow_hashes",
        re.compile(r"\$(?:1|5|6|y|2a|2b|2y|argon2id)\$[A-Za-z0-9./$+=,-]{16,}"),
        "[REDACTED_PASSWORD_HASH]",
    ),
    (
        "ssh_keys",
        re.compile(r"\b(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp\d+)\s+AAAA[A-Za-z0-9+/=]{20,}(?:\s+\S+)?"),
        "[REDACTED_SSH_KEY]",
    ),
    (
        "url_credentials",
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|ftps?|https?|ldap)://)"
            r"([^:@/\s]{1,64}):([^@\s]{1,128})@"
        ),
        r"\1[REDACTED_USER]:[REDACTED_PASS]@",
    ),
    (
        "aws_keys",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "api_keys",
        re.compile(
            r"\b(?:"
            r"sk-proj-[A-Za-z0-9_-]{16,}|"
            r"sk-ant-[A-Za-z0-9_-]{16,}|"
            r"sk-(?:live|test)_[A-Za-z0-9]{16,}|"
            r"rk_(?:live|test)_[A-Za-z0-9]{16,}|"
            r"sk-[A-Za-z0-9_-]{16,}|"
            r"gh[pousr]_[A-Za-z0-9]{20,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|"
            r"glpat-[A-Za-z0-9_-]{16,}|"
            r"AIza[0-9A-Za-z_-]{30,}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"hf_[A-Za-z0-9]{20,}"
            r")\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "jwt_tokens",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "http_auth_headers",
        re.compile(
            r"(?i)((?:Proxy-)?Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\s*:\s*"
            r"(?:(?:Basic|Bearer|Token|Digest)\s+)?[^\r\n\",}]{6,}"
        ),
        r"\1: [REDACTED_AUTH]",
    ),
    (
        "passwords_and_secrets",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey|"
            r"access_token|refresh_token|auth_token|private_key|session_id|db_pass|smtp_pass|"
            r"aws_secret_access_key|token)\s*[:=]\s*[\"']?)([^\"'\s&,;}\]]{3,})"
        ),
        r"\1[REDACTED_SECRET]",
    ),
    (
        "emails",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "home_paths",
        re.compile(r"(/(?:home|Users)/)([A-Za-z0-9._-]+)"),
        r"\1[USER]",
    ),
    (
        "mac_addresses",
        re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b"),
        "[REDACTED_MAC]",
    ),
    (
        "ibans",
        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{12,28}\b"),
        "[REDACTED_IBAN]",
    ),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,128}\b")

# Independent fail-closed verification patterns (must NEVER appear in scrubbed text)
RESIDUAL_SECRET_CHECKS: list[tuple[str, re.Pattern[str]]] = [
    ("Clé privée PEM", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Clé AWS AKIA/ASIA", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Clé API OpenAI/Anthropic/GitHub/Google", re.compile(r"\b(?:sk-proj-|sk-ant-|ghp_|github_pat_|AIza)[A-Za-z0-9_-]{12,}")),
    ("Jeton JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")),
    ("Hash /etc/shadow", re.compile(r"\$(?:6|y|2b|argon2id)\$[A-Za-z0-9./$+=,-]{16,}")),
]


def _luhn_valid(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    freq: dict[str, int] = {}
    for ch in token:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_high_entropy_secret(token: str) -> bool:
    """Detect unknown secret strings via mixed character classes + Shannon entropy."""
    if token.startswith("REDACTED_") or token.startswith("[REDACTED"):
        return False
    # Skip obvious harmless Linux identifiers (package versions, snake/kebab IDs, hex-free words)
    if token.startswith(("linux-image-", "CVE-", "GHSA-", "USN-", "DSA-")):
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    if sum((has_upper, has_lower, has_digit)) < 3:
        return False
    return _shannon_entropy(token) >= 4.2


def verify_safe_for_ai(
    text: str,
    *,
    extra_secrets: list[str] | None = None,
) -> tuple[bool, str | None]:
    """Fail-closed verification ensuring no known or stored secret remains before sending to an AI."""
    for label, pattern in RESIDUAL_SECRET_CHECKS:
        if pattern.search(text):
            return False, f"Blocage sécurité confidentialité : motif sensible résiduel détecté ({label})."
    for secret in extra_secrets or []:
        if secret and len(secret) >= 6 and secret in text:
            return False, "Blocage sécurité confidentialité : une clé API enregistrée dans le coffre a été détectée dans le payload."
    return True, None


def scrub_with_report(
    text: str,
    *,
    hostname: str = "",
    username: str = "",
    mask_ips: bool = True,
    mask_high_entropy: bool = True,
    extra_secrets: list[str] | None = None,
) -> ScrubReport:
    """Redact all sensitive data and return both the sanitized text and redaction metrics."""
    cleaned = text
    counts: dict[str, int] = {}

    def _bump(cat: str, n: int) -> None:
        if n > 0:
            counts[cat] = counts.get(cat, 0) + n

    # Redact any explicitly known local vault secrets first (even non-standard key formats)
    vault_hits = 0
    for secret in extra_secrets or []:
        if secret and len(secret) >= 6 and secret in cleaned:
            occurrences = cleaned.count(secret)
            cleaned = cleaned.replace(secret, "[REDACTED_VAULT_KEY]")
            vault_hits += occurrences
    _bump("vault_api_keys", vault_hits)

    for category, pattern, replacement in SCRUB_RULES:
        cleaned, n = pattern.subn(replacement, cleaned)
        _bump(category, n)

    # Credit cards (Luhn-verified)
    card_count = 0

    def _replace_card(match: re.Match[str]) -> str:
        nonlocal card_count
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 16 and digits[0] in ("3", "4", "5", "6") and _luhn_valid(digits):
            card_count += 1
            return "[REDACTED_CARD]"
        return match.group(0)

    cleaned = CARD_RE.sub(_replace_card, cleaned)
    _bump("credit_cards", card_count)

    # Hostname masking
    if hostname and len(hostname) >= 3 and hostname.lower() not in ("localhost", "ubuntu", "debian", "fedora"):
        cleaned, n = re.subn(re.escape(hostname), "[HOST]", cleaned, flags=re.IGNORECASE)
        _bump("hostname", n)

    # Explicit username masking
    if username and len(username) >= 3 and username.lower() not in ("root", "ubuntu", "debian", "fedora", "user", "admin"):
        cleaned, n = re.subn(rf"\b{re.escape(username)}\b", "[USER]", cleaned)
        _bump("username", n)

    # IPv4 & IPv6 masking (keeping loopback for diagnostic clarity)
    if mask_ips:
        ip_map: dict[str, str] = {}
        ip_hits = 0

        def _replace_ipv4(match: re.Match[str]) -> str:
            nonlocal ip_hits
            ip = match.group(0)
            if ip in ("127.0.0.1", "0.0.0.0", "127.0.0.53"):
                return ip
            if ip not in ip_map:
                ip_map[ip] = f"[IP_{len(ip_map) + 1}]"
            ip_hits += 1
            return ip_map[ip]

        cleaned = IPV4_RE.sub(_replace_ipv4, cleaned)
        _bump("ip_addresses", ip_hits)

        ip6_map: dict[str, str] = {}
        ip6_hits = 0

        def _replace_ipv6(match: re.Match[str]) -> str:
            nonlocal ip6_hits
            addr = match.group(0)
            if addr in ("::1", "::") or addr.count(":") < 2:
                return addr
            # Avoid matching timestamps like 12:34:56
            if re.fullmatch(r"\d{2}:\d{2}:\d{2}", addr):
                return addr
            if addr not in ip6_map:
                ip6_map[addr] = f"[IP6_{len(ip6_map) + 1}]"
            ip6_hits += 1
            return ip6_map[addr]

        cleaned = IPV6_RE.sub(_replace_ipv6, cleaned)
        _bump("ip_addresses", ip6_hits)

    # High-entropy unknown token masking
    if mask_high_entropy:
        entropy_hits = 0

        def _replace_entropy(match: re.Match[str]) -> str:
            nonlocal entropy_hits
            tok = match.group(0)
            if _is_high_entropy_secret(tok):
                entropy_hits += 1
                return "[REDACTED_HIGH_ENTROPY]"
            return tok

        cleaned = HIGH_ENTROPY_CANDIDATE_RE.sub(_replace_entropy, cleaned)
        _bump("high_entropy_secrets", entropy_hits)

    safe, block_reason = verify_safe_for_ai(cleaned, extra_secrets=extra_secrets)
    return ScrubReport(
        scrubbed_text=cleaned,
        redactions_by_category=counts,
        blocked=not safe,
        block_reason=block_reason,
    )


def scrub_text(
    text: str,
    *,
    hostname: str = "",
    username: str = "",
    mask_ips: bool = True,
) -> str:
    """Convenience wrapper returning only the scrubbed text."""
    return scrub_with_report(
        text,
        hostname=hostname,
        username=username,
        mask_ips=mask_ips,
    ).scrubbed_text
