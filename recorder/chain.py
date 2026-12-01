"""Append-only, SHA-256 hash-chained JSONL log.

Each line is a JSON object with two extra fields:
    prev  -- the ``hash`` of the previous record (64 zeros for the first record)
    hash  -- SHA-256 over the canonical JSON of the record *including* ``prev`` but
             excluding ``hash`` itself
Editing, deleting, inserting or reordering any record breaks every hash after it, which
``verify()`` reports. This is the local half of the evidence store; the S3 Object Lock
upload (later) makes the file itself immutable, the chain makes tampering detectable.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding used for every hash in TriggerHunt."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


class ChainWriter:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.seq = 0
        self.head = GENESIS
        if self.path.exists():  # resume an existing chain
            for record in _read(self.path):
                self.seq = record["seq"] + 1
                self.head = record["hash"]

    def append(self, record: dict) -> dict:
        if {"seq", "prev", "hash"} & record.keys():
            raise ValueError("seq/prev/hash are reserved")
        body = {**record, "seq": self.seq, "prev": self.head}
        body["hash"] = sha256_hex(body)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(canonical(body).decode("utf-8") + "\n")
        self.seq += 1
        self.head = body["hash"]
        return body


@dataclass
class VerifyResult:
    ok: bool
    records: int
    head: str
    error: str | None = None


def _read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def verify(path: Path | str) -> VerifyResult:
    prev = GENESIS
    records = _read(Path(path))
    for i, rec in enumerate(records):
        claimed = rec.get("hash")
        body = {k: v for k, v in rec.items() if k != "hash"}
        if rec.get("seq") != i:
            return VerifyResult(False, i, prev, f"record {i}: seq is {rec.get('seq')}")
        if rec.get("prev") != prev:
            return VerifyResult(False, i, prev, f"record {i}: prev does not match previous hash")
        if sha256_hex(body) != claimed:
            return VerifyResult(False, i, prev, f"record {i}: content hash mismatch")
        prev = claimed
    return VerifyResult(True, len(records), prev)


if __name__ == "__main__":
    import sys

    result = verify(sys.argv[1])
    print(
        f"{'OK' if result.ok else 'BROKEN'} records={result.records} head={result.head} {result.error or ''}"
    )
    raise SystemExit(0 if result.ok else 1)
