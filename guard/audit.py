"""G's append-only, hash-chained audit log with a monotonic counter (SPEC R5, P3).

Each entry is {seq, prev, ts, event}; its hash h = SHA-256(JCS(entry)) becomes the
next entry's `prev`. After every append the entry count is written to a separate
monotonic counter file (stand-in for a TPM/secure-element monotonic counter). On
load, a broken chain or a counter ahead of the chain (i.e. state was rolled back to
an older copy) raises, and G starts frozen.

P3 (minimal retention): events carry hashes of signed messages, never their plaintext.

Transparency: the entry hashes are also the leaves of an RFC 6962-style Merkle tree.
Only the root (a "checkpoint") is published, so anyone can hold G to its history while
learning nothing; an inclusion proof for one entry reveals only O(log n) hashes.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

from ibtc_common.jcs import jcs, parse
from ibtc_common.merkle import (  # noqa: F401
    _leaf,
    consistency_proof,
    entry_hash,
    merkle_path,
    merkle_root,
    verify_inclusion,
)

GENESIS = "0" * 64


class AuditError(Exception):
    """Chain tampering or rollback detected."""


def _hash(entry: dict) -> str:
    return hashlib.sha256(jcs(entry)).hexdigest()


class AuditLog:
    def __init__(self, path: Path | None = None, counter_path: Path | None = None):
        self.path = Path(path) if path else None
        self.counter_path = Path(counter_path) if counter_path else None
        self.entries: list[dict] = []
        self.head = GENESIS
        self._lock = threading.Lock()

    # ------------------------------------------------------------- load / verify

    def load(self) -> list[dict]:
        """Load and verify the chain from disk. Returns the events in order."""
        entries = []
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    entries.append(parse(line))
        self.entries, self.head = self.verify(entries)
        counter = self._read_counter()
        if counter > len(self.entries):
            raise AuditError(f"rollback detected: counter={counter} > chain length "
                             f"{len(self.entries)}")
        if counter < len(self.entries):
            raise AuditError("counter behind chain (counter reset?)")
        return [e["event"] for e in self.entries]

    @staticmethod
    def verify(entries: list[dict]) -> tuple[list[dict], str]:
        prev = GENESIS
        for i, rec in enumerate(entries):
            body = {k: v for k, v in rec.items() if k != "h"}
            if rec.get("seq") != i or rec.get("prev") != prev or rec.get("h") != _hash(body):
                raise AuditError(f"chain broken at entry {i}")
            prev = rec["h"]
        return entries, prev

    def _read_counter(self) -> int:
        if self.counter_path and self.counter_path.exists():
            return int(self.counter_path.read_text().strip() or 0)
        return 0

    # ------------------------------------------------------------- append

    def append(self, event: dict, ts: int) -> dict:
        with self._lock:
            body = {"seq": len(self.entries), "prev": self.head, "ts": ts, "event": event}
            rec = {**body, "h": _hash(body)}
            if self.path:
                with open(self.path, "a") as f:
                    f.write(json.dumps(rec, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            if self.counter_path:
                tmp = self.counter_path.with_suffix(".tmp")
                tmp.write_text(str(len(self.entries) + 1))
                os.replace(tmp, self.counter_path)
            self.entries.append(rec)
            self.head = rec["h"]
            return rec

    # ------------------------------------------------------------- transparency

    def checkpoint(self) -> dict:
        leaves = [_leaf(e["h"]) for e in self.entries]
        return {"size": len(leaves), "root": merkle_root(leaves).hex()}

    def inclusion(self, index: int, size: int | None = None) -> dict:
        size = len(self.entries) if size is None else size
        leaves = [_leaf(e["h"]) for e in self.entries[:size]]
        return {"index": index, "size": size, "path": merkle_path(leaves, index),
                "root": merkle_root(leaves).hex()}

    def consistency(self, first: int, second: int) -> dict:
        """RFC 6962 proof that the tree of size `first` is a prefix of size `second`."""
        leaves = [_leaf(e["h"]) for e in self.entries[:second]]
        return {"from": first, "to": second, "proof": consistency_proof(leaves, first),
                "root": merkle_root(leaves).hex()}

    def find(self, pred) -> list[int]:
        return [i for i, e in enumerate(self.entries) if pred(e["event"])]
