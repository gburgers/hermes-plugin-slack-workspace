"""Tests for fail-closed Slack workspace authorization."""

import pytest

from security import AccessDenied, authorize

TOKEN = "xoxb-fake-test-token"
CHANNEL = "C0123456789"
OTHER_CHANNEL = "C9876543210"


@pytest.fixture
def context(tmp_path):
    profile = tmp_path / "profile"
    profile.mkdir()

    return {
        "profile_home": profile,
        "scope_home": profile,
        "secrets": {"SLACK_BOT_TOKEN": TOKEN},
        "allowed_channels": [CHANNEL],
        "channel": CHANNEL,
    }


def test_authorized_channel(context):
    assert authorize(**context) == TOKEN


def test_private_channel(context):
    context["channel"] = "G0123456789"
    context["allowed_channels"] = ["G0123456789"]

    assert authorize(**context) == TOKEN


def test_cross_profile_scope_denied(context, tmp_path):
    other = tmp_path / "other-profile"
    other.mkdir()
    context["scope_home"] = other

    with pytest.raises(AccessDenied):
        authorize(**context)


def test_missing_profile_directory_denied(context, tmp_path):
    context["profile_home"] = tmp_path / "missing"

    with pytest.raises(AccessDenied):
        authorize(**context)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("profile_home", None),
        ("scope_home", None),
        ("secrets", None),
        ("secrets", {}),
        ("secrets", {"SLACK_BOT_TOKEN": ""}),
        ("secrets", {"SLACK_BOT_TOKEN": "xapp-fake-token"}),
        ("allowed_channels", None),
        ("allowed_channels", []),
        ("allowed_channels", CHANNEL),
        ("allowed_channels", ["*"]),
        ("allowed_channels", [CHANNEL, 123]),
        ("allowed_channels", [CHANNEL, "*"]),
        ("channel", OTHER_CHANNEL),
        ("channel", ""),
        ("channel", "#general"),
        ("channel", "D0123456789"),
        ("channel", None),
    ],
)
def test_invalid_context_denied(context, key, value):
    context[key] = value

    with pytest.raises(AccessDenied):
        authorize(**context)


def test_no_environment_fallback(context, monkeypatch):
    monkeypatch.setenv("SLACK_BOT_TOKEN", TOKEN)
    context["secrets"] = {}

    with pytest.raises(AccessDenied):
        authorize(**context)


def test_exception_does_not_expose_token(context):
    context["channel"] = OTHER_CHANNEL

    with pytest.raises(AccessDenied) as exc:
        authorize(**context)

    assert TOKEN not in str(exc.value)
