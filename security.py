"""Fail-closed authorization for Slack workspace tools."""

import re
from collections.abc import Mapping
from pathlib import Path

_CHANNEL_ID = re.compile(r"[CG][A-Z0-9]+")
_BOT_TOKEN = re.compile(r"xoxb-[A-Za-z0-9-]+")


class AccessDenied(Exception):
    """The requested Slack operation is not authorized."""


def authorize(
    *,
    profile_home: str | Path | None,
    scope_home: str | Path | None,
    secrets: Mapping[str, str] | None,
    allowed_channels: object,
    channel: str,
) -> str:
    """Authorize a channel operation and return its scoped bot token.

    Never fall back to process environment variables.
    Never include credentials in exception messages.
    """
    if not profile_home or not scope_home:
        raise AccessDenied("No active profile credential scope.")

    try:
        active_home = Path(profile_home).resolve(strict=True)
        credential_home = Path(scope_home).resolve(strict=True)
    except OSError, RuntimeError, TypeError, ValueError:
        raise AccessDenied("Invalid profile home.") from None

    if not active_home.is_dir() or active_home != credential_home:
        raise AccessDenied("Profile credential scope mismatch.")

    if secrets is None:
        raise AccessDenied("No scoped credentials available.")

    if not isinstance(allowed_channels, list) or not allowed_channels:
        raise AccessDenied("No valid channel allowlist configured.")

    if any(
        not isinstance(item, str) or not _CHANNEL_ID.fullmatch(item)
        for item in allowed_channels
    ):
        raise AccessDenied("Invalid channel allowlist.")

    if not isinstance(channel, str) or not _CHANNEL_ID.fullmatch(channel):
        raise AccessDenied("Invalid Slack channel ID.")

    if channel not in allowed_channels:
        raise AccessDenied("Slack channel is not authorized.")

    token = secrets.get("SLACK_BOT_TOKEN")

    if not isinstance(token, str) or not _BOT_TOKEN.fullmatch(token):
        raise AccessDenied("No valid scoped Slack bot token.")

    return token
