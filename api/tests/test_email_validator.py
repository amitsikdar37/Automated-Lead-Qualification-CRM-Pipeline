import dns.exception
import dns.resolver
import pytest

from app.services import email_validator


class _FakeMXRecord:
    def __init__(self, exchange: str) -> None:
        self.exchange = exchange


def test_valid_business_email_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "resolve",
        lambda self, domain, rdtype: [_FakeMXRecord("mail.freshcartlogistics.com.")],
    )

    result = email_validator.validate_email("  Ananya@FreshCartLogistics.COM  ")

    assert result.normalized_email == "ananya@freshcartlogistics.com"
    assert result.domain == "freshcartlogistics.com"
    assert result.email_type == "business"
    assert result.has_mx_record is True
    assert result.reason is None


@pytest.mark.parametrize(
    "email",
    [
        "founder@gmail.com",
        "owner@rediffmail.com",
        "buyer@yahoo.co.in",
    ],
)
def test_personal_domains_classified_not_blocked(
    monkeypatch: pytest.MonkeyPatch,
    email: str,
) -> None:
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "resolve",
        lambda self, domain, rdtype: [_FakeMXRecord("mx.provider.example.")],
    )

    result = email_validator.validate_email(email)

    assert result.email_type == "personal"
    assert result.has_mx_record is True


@pytest.mark.parametrize(
    "email",
    [
        "spammer@mailinator.com",
        "spammer@sub.mailinator.com",
        "spammer@mailinator.com.",
        "temp@10minutemail.com",
    ],
)
def test_disposable_domains_and_bypasses_blocked_without_dns(
    monkeypatch: pytest.MonkeyPatch,
    email: str,
) -> None:
    def _fail_if_dns_called(self: object, domain: str, rdtype: str) -> list[object]:
        raise AssertionError("DNS lookup must not run for disposable emails")

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _fail_if_dns_called)

    result = email_validator.validate_email(email)

    assert result.email_type == "disposable"
    assert result.has_mx_record is False
    assert result.reason is not None


@pytest.mark.parametrize(
    "email",
    [
        "",
        "not-an-email",
        "two@@example.com",
        "user@localhost",
        ".leadingdot@example.com",
        "double..dot@example.com",
        "user@.example.com",
        "user@-example.com",
        "user@example.c",
        "user@example.com\nBcc: victim@example.com",
    ],
)
def test_invalid_syntax_rejected_without_dns(
    monkeypatch: pytest.MonkeyPatch,
    email: str,
) -> None:
    def _fail_if_dns_called(self: object, domain: str, rdtype: str) -> list[object]:
        raise AssertionError("DNS lookup must not run for invalid syntax")

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _fail_if_dns_called)

    result = email_validator.validate_email(email)

    assert result.email_type == "invalid"
    assert result.has_mx_record is False


@pytest.mark.parametrize(
    "exc",
    [
        dns.resolver.NXDOMAIN(),
        dns.resolver.NoAnswer(),
        dns.exception.Timeout(),
    ],
)
def test_missing_or_timeout_mx_returns_false_gracefully(
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
) -> None:
    def _raise_dns_error(self: object, domain: str, rdtype: str) -> list[object]:
        raise exc

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _raise_dns_error)

    result = email_validator.validate_email("ghost@nonexistent-example.com")

    assert result.email_type == "business"
    assert result.has_mx_record is False
    assert result.reason == "Domain has no valid MX record"


def test_null_mx_record_treated_as_no_mx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "resolve",
        lambda self, domain, rdtype: [_FakeMXRecord(".")],
    )

    result = email_validator.validate_email("user@parked-domain.com")

    assert result.email_type == "business"
    assert result.has_mx_record is False