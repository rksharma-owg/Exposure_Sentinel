"""DeHashed integration.

This module is the ONLY place that talks to the real DeHashed API. It:

- Uses the official ``https://api.dehashed.com`` endpoint family.
- Authenticates with the API key via the documented ``Authorization: Bearer``
  header (DeHashed accepts the API key as the Bearer token).
- Never logs the key — the structured-log scrubber also rewrites accidental
  occurrences.
- Maps HTTP failures to a sanitized error category exposed to callers.
- Returns typed Pydantic models; raw dicts are never passed to the LLM.
"""
