"""
test_redirect_validation
~~~~~~~~~~~~~~~~~~~~~~~~

Regression tests for validate_redirect_url backslash handling.

:copyright: (c) 2019-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.
"""

from urllib.parse import urlsplit

import pytest

from flask_security.utils import validate_redirect_url


@pytest.mark.parametrize(
    "url",
    [
        "//evil.example/",
        "///evil.example/",
        "////evil.example/",
        "https://evil.example/",
        "https://example.com.evil.example/",
        "https://example.com@evil.example/",
        "javascript:alert(1)",
        "data:text/html,x",
        "https:///evil.example/",
    ],
)
def test_validate_redirect_url_rejects_external(app, client, url):
    with app.test_request_context("https://example.com/login"):
        assert validate_redirect_url(url) is False


@pytest.mark.parametrize(
    "url",
    [
        "/\\evil.example/",
        "\\\\evil.example/",
        " /\\evil.example/",
    ],
)
def test_validate_redirect_url_rejects_backslash_protocol_relative(app, client, url):
    # The examples from issue #1360. Flask-Security 5.9.4 returned True for
    # each of these because urllib sees a relative path with no netloc. A
    # browser treats "\" as "/" for http(s) URLs and resolves all three to
    # https://evil.example/, so they must be rejected.
    assert urlsplit(url).netloc == ""
    assert urlsplit(url.replace("\\", "/")).netloc == "evil.example"
    with app.test_request_context("https://example.com/login"):
        assert validate_redirect_url(url) is False


@pytest.mark.parametrize(
    "url",
    [
        "/account",
        "account",
        "?next=/account",
        "#section",
        "//example.com/account",
        "https://example.com/account",
        "http://example.com/account",
        "/reports\\2026",
    ],
)
def test_validate_redirect_url_allows_same_site(app, client, url):
    with app.test_request_context("https://example.com/login"):
        assert validate_redirect_url(url) is True


def test_validate_redirect_url_backslash_cannot_spoof_subdomain(app, client):
    app.config["SERVER_NAME"] = "example.com"
    app.config["SECURITY_REDIRECT_ALLOW_SUBDOMAINS"] = True
    with app.test_request_context("https://example.com/login"):
        # Issue #1360's allow-list example. urllib reports the netloc as
        # "evil.example\.example.com", which ends with ".example.com", but a
        # browser resolves it to https://evil.example/.example.com.
        assert validate_redirect_url("https://evil.example\\.example.com") is False
        assert validate_redirect_url("https://sub.example.com/account") is True


def test_validate_redirect_url_side_domains(app, client):
    app.config["SECURITY_REDIRECT_BASE_DOMAIN"] = "example.com"
    app.config["SECURITY_REDIRECT_ALLOWED_SUBDOMAINS"] = ["auth", "."]
    with app.test_request_context("https://example.com/login"):
        assert validate_redirect_url("https://auth.example.com/login") is True
        assert validate_redirect_url("https://example.com/") is True
        assert validate_redirect_url("https://evil.example/") is False


@pytest.mark.parametrize(
    "next_url",
    [
        "/\\evil.example/",
        "\\\\evil.example/",
        " /\\evil.example/",
    ],
)
def test_login_rejects_backslash_next(client, get_message, next_url):
    response = client.post(
        "/login",
        data=dict(
            email="matt@lp.com",
            password="password",
            next=next_url,
        ),
    )
    assert get_message("INVALID_REDIRECT") in response.data
