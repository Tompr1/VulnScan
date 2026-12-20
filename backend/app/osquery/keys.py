"""
Enrollment secrets, node keys and public ids.

All are 256-bit random values (the public id 128-bit): a SHA-256 digest is
enough to store a secret (no password hashing needed against guessing), and
digests are compared in constant time.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

# osquery sends its node key in the request body and, since 5.x, in this
# header too ("Authorization: NodeKey <node_key>").
NODE_KEY_SCHEME = "NodeKey"


def new_secret() -> str:
    """Never starts with "-": a command line would read it as an option."""
    while True:
        value = secrets.token_urlsafe(32)
        if not value.startswith("-"):
            return value


def new_public_id() -> str:
    """Names a client in the agents' URL: random, so that it says nothing of
    the client and cannot be guessed from another client's."""
    return secrets.token_urlsafe(16).replace("-", "a").replace("_", "b")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def matches(value: str | None, stored_digest: str | None) -> bool:
    return bool(value) and bool(stored_digest) and hmac.compare_digest(digest(value), stored_digest)
