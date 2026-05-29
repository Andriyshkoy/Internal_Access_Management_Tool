from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any

SENSITIVE_KEY_PARTS = {
    "access_token",
    "api_key",
    "assertion",
    "authorization",
    "client_secret",
    "code",
    "cookie",
    "credential",
    "encrypted",
    "password",
    "plaintext",
    "provisioning_config",
    "refresh_token",
    "secret",
    "token",
    "value",
}

NORMALIZED_SENSITIVE_KEY_PARTS = {
    re.sub(r"[^a-z0-9]+", "", part.lower()) for part in SENSITIVE_KEY_PARTS
}
SAFE_METADATA_KEYS = {
    "reasoncode",
}

MAX_STRING_LENGTH = 300
MAX_LIST_ITEMS = 10
MAX_DICT_ITEMS = 50
MAX_DEPTH = 8


def normalize_sensitive_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", key.lower())


def sensitive_key(key: str) -> bool:
    normalized = normalize_sensitive_key(key)
    if normalized in SAFE_METADATA_KEYS:
        return False
    return any(part in normalized for part in NORMALIZED_SENSITIVE_KEY_PARTS)


def sanitize_metadata(value: Any, *, _depth: int = 0) -> Any:
    if _depth >= MAX_DEPTH:
        return "[truncated]"

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_DICT_ITEMS:
                sanitized["__truncated__"] = True
                break
            key_text = str(key)
            if sensitive_key(key_text):
                continue
            sanitized[key_text] = sanitize_metadata(item, _depth=_depth + 1)
        return sanitized

    if isinstance(value, list | tuple | set):
        items = list(value)
        sanitized_list = [
            sanitize_metadata(item, _depth=_depth + 1)
            for item in items[:MAX_LIST_ITEMS]
        ]
        if len(items) > MAX_LIST_ITEMS:
            sanitized_list.append("[truncated]")
        return sanitized_list

    if isinstance(value, datetime):
        normalized = value
        if normalized.tzinfo is None or normalized.utcoffset() is None:
            normalized = normalized.replace(tzinfo=timezone.utc)
        return normalized.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    if isinstance(value, date):
        return value.isoformat()

    if isinstance(value, str):
        return value[:MAX_STRING_LENGTH]

    if isinstance(value, int | float | bool) or value is None:
        return value

    return str(value)[:MAX_STRING_LENGTH]
