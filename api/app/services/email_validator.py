from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
from typing import Literal

import dns.exception
import dns.resolver

EmailType = Literal["business", "personal", "disposable", "invalid"]

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_LOCAL_PART_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z][a-z0-9-]{0,61}[a-z0-9]$")


@dataclass(frozen=True)
class EmailValidationResult:
    normalized_email: str
    domain: str
    email_type: EmailType
    has_mx_record: bool
    reason: str | None = None


def _load_domain_set(filename: str) -> frozenset[str]:
    """Load lowercase domains from a bundled data file, ignoring blanks/comments."""
    path = _DATA_DIR / filename
    domains: set[str] = set()
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            entry = line.strip().lower().rstrip(".")
            if entry and not entry.startswith("#"):
                domains.add(entry)
    return frozenset(domains)


@lru_cache
def get_disposable_domains() -> frozenset[str]:
    return _load_domain_set("disposable_domains.txt")


@lru_cache
def get_personal_domains() -> frozenset[str]:
    return _load_domain_set("personal_domains.txt")


def _is_valid_syntax(normalized_email: str) -> tuple[bool, str]:
    """Validate email syntax strictly using linear-time checks (no ReDoS)."""
    if not normalized_email or len(normalized_email) > 254:
        return False, ""
    if any(ch.isspace() or ord(ch) < 32 for ch in normalized_email):
        return False, ""
    if normalized_email.count("@") != 1:
        return False, ""

    local_part, raw_domain = normalized_email.split("@", 1)
    # Strip trailing root dot so "spam@mailinator.com." cannot bypass blocklists.
    domain = raw_domain.rstrip(".")

    if not _LOCAL_PART_RE.match(local_part):
        return False, domain
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        return False, domain

    if not domain or len(domain) > 253 or "." not in domain:
        return False, domain

    labels = domain.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return False, domain
    if not _TLD_RE.match(labels[-1]):
        return False, domain

    return True, domain


def _matches_domain_or_parent(domain: str, domain_set: frozenset[str]) -> bool:
    """Match exact domain or any parent suffix (stops at 2+ labels, never bare TLD)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in domain_set:
            return True
    return False


def _has_valid_mx_record(domain: str, timeout_seconds: float = 2.0) -> bool:
    """Return True if the domain publishes at least one non-null MX record."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds + 1.0

    try:
        answers = resolver.resolve(domain, "MX")
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return False

    for record in answers:
        exchange = str(record.exchange).strip()
        # RFC 7505 "Null MX" (0 .) explicitly means the domain rejects all mail.
        if exchange and exchange != ".":
            return True
    return False


def validate_email(email: str) -> EmailValidationResult:
    """Normalize, validate syntax, block disposable domains, classify, and check MX."""
    normalized = email.strip().lower()
    is_valid, domain = _is_valid_syntax(normalized)

    if not is_valid:
        return EmailValidationResult(
            normalized_email=normalized,
            domain=domain,
            email_type="invalid",
            has_mx_record=False,
            reason="Invalid email syntax",
        )

    # Canonicalize trailing root dot on the normalized email as well.
    local_part = normalized.split("@", 1)[0]
    canonical_email = f"{local_part}@{domain}"

    if _matches_domain_or_parent(domain, get_disposable_domains()):
        return EmailValidationResult(
            normalized_email=canonical_email,
            domain=domain,
            email_type="disposable",
            has_mx_record=False,
            reason="Disposable email domain is blocked",
        )

    email_type: EmailType = (
        "personal" if domain in get_personal_domains() else "business"
    )
    has_mx = _has_valid_mx_record(domain)
    reason = None if has_mx else "Domain has no valid MX record"

    return EmailValidationResult(
        normalized_email=canonical_email,
        domain=domain,
        email_type=email_type,
        has_mx_record=has_mx,
        reason=reason,
    )