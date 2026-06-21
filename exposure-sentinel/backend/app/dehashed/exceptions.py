"""Sanitized DeHashed error categories."""
from __future__ import annotations

import enum


class DehashedErrorCategory(str, enum.Enum):
    INVALID_API_KEY = "invalid_api_key"
    UNAUTHORIZED = "unauthorized"
    SUBSCRIPTION_OR_QUOTA = "subscription_or_quota"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    NETWORK_FAILURE = "network_failure"
    SERVICE_UNAVAILABLE = "dehashed_service_unavailable"
    BAD_QUERY = "bad_query"
    UNKNOWN = "unknown"


HUMAN_MESSAGES = {
    DehashedErrorCategory.INVALID_API_KEY: "Invalid or unauthorized API key. "
    "Please verify your DeHashed subscription and enter a valid key.",
    DehashedErrorCategory.UNAUTHORIZED: "Unauthorized. The API key was rejected.",
    DehashedErrorCategory.SUBSCRIPTION_OR_QUOTA: "Subscription or quota issue. "
    "Check your DeHashed plan and remaining credits.",
    DehashedErrorCategory.RATE_LIMIT_EXCEEDED: "Rate limit exceeded. Wait and retry.",
    DehashedErrorCategory.NETWORK_FAILURE: "Network failure reaching DeHashed.",
    DehashedErrorCategory.SERVICE_UNAVAILABLE: "DeHashed service is unavailable.",
    DehashedErrorCategory.BAD_QUERY: "Malformed DeHashed query expression.",
    DehashedErrorCategory.UNKNOWN: "Unknown DeHashed error.",
}


class DehashedError(Exception):
    def __init__(self, category: DehashedErrorCategory, detail: str | None = None) -> None:
        self.category = category
        self.detail = detail
        super().__init__(HUMAN_MESSAGES[category])

    @property
    def human_message(self) -> str:
        return HUMAN_MESSAGES[self.category]
