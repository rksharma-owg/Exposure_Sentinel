"""Security primitives: secrets store, envelope encryption, audit log, RBAC,
redaction, and rate limiting.

The DeHashed API key NEVER appears in:
- logs (we use a dedicated log filter to scrub any accidental mention)
- database records (we store only an opaque reference + masked prefix/suffix)
- prompts / LLM context (the MCP layer never returns the key to the model)
- error messages (errors are mapped to sanitized categories)

The key is fetched on demand from the configured secrets backend and held only
in process memory for the duration of a single HTTP request to DeHashed.
"""
