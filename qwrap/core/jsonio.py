"""Canonical JSON serialization and NSA CNSA 2.0 SHA-512 hashing (FIPS 180-4)."""

import hashlib
import json
from typing import Any


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def canonical_sha512(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha512(payload.encode("utf-8")).hexdigest()
