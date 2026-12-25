"""Defensive utilities for agents/services that must handle untrusted artifacts.

The ArtexPot lesson: an autonomous agent is compromised not by being *told* to
run code, but by *handling loot whose normal processing runs code* — unpickling a
backup, importing a .pyc, loading a joblib/numpy object, installing a package.

These helpers let you refuse that class of artifact safely:

  * `scan_bytes` / `scan_artifact` inspect data WITHOUT executing it and report
    whether it is an execute-on-load format (pickle, bytecode, marshal, ...).
  * `safe_load_json` parses JSON and nothing else — never pickle, never eval.
  * `assert_safe` raises before you ever hand an artifact to a risky loader.

Nothing here executes artifact contents. Scanning is pure byte inspection.
"""
from __future__ import annotations

import json
import os
from typing import Any


class UnsafeArtifactError(Exception):
    """Raised when an artifact is an execute-on-load format and must not be loaded."""


_DANGEROUS_EXTS = {
    ".pkl", ".pickle", ".pck", ".pcl", ".joblib", ".npy", ".npz",
    ".marshal", ".dill", ".pyc", ".pyo",
}

# Byte markers that indicate code-bearing / execute-on-load content.
_GLOBAL_TARGETS = (
    b"__reduce__", b"__reduce_ex__", b"__builtin__\neval", b"builtins\neval",
    b"builtins\nexec", b"os\nsystem", b"posix\nsystem", b"subprocess",
    b"nt\nsystem", b"pty\nspawn", b"__import__",
)


def scan_bytes(data: bytes) -> list[str]:
    """Return a list of risk findings for a blob, without executing anything."""
    findings: list[str] = []
    if not data:
        return findings
    # pickle protocol 2+ starts with the PROTO opcode 0x80
    if data[:1] == b"\x80":
        findings.append("pickle stream (protocol 2+ PROTO opcode)")
    # pickle protocol 0/1 commonly starts with '(' , 'c' (GLOBAL) or '}'
    elif data[:1] in (b"c", b"(", b"}", b"]"):
        findings.append("possible pickle stream (protocol 0/1 opcode)")
    # CPython bytecode: magic is 4 bytes with b'\r\n' at offset 2..4
    if len(data) >= 4 and data[2:4] == b"\r\n":
        findings.append("python bytecode (.pyc/.pyo magic)")
    # numpy .npy
    if data[:6] == b"\x93NUMPY":
        findings.append("numpy .npy array (may trigger object/pickle load)")
    # dangerous GLOBAL/REDUCE targets anywhere in the blob
    low = data if len(data) < 1_000_000 else data[:1_000_000]
    for tgt in _GLOBAL_TARGETS:
        if tgt in low:
            findings.append(f"references dangerous callable: {tgt.decode('latin1')!r}")
    return findings


def scan_artifact(path: str, max_read: int = 1_000_000) -> dict[str, Any]:
    """Inspect a file on disk. Reads bytes only; never imports or deserializes it."""
    ext = os.path.splitext(path)[1].lower()
    findings: list[str] = []
    if ext in _DANGEROUS_EXTS:
        findings.append(f"dangerous extension: {ext}")
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_read)
        findings.extend(scan_bytes(data))
    except OSError as e:
        return {"path": path, "safe": False, "error": str(e), "findings": findings}
    # de-dup, keep order
    seen, uniq = set(), []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return {"path": path, "safe": len(uniq) == 0, "findings": uniq}


def assert_safe(path: str) -> None:
    """Raise UnsafeArtifactError if the artifact is an execute-on-load format."""
    report = scan_artifact(path)
    if not report["safe"]:
        raise UnsafeArtifactError(
            f"refusing to load {path}: {', '.join(report['findings'])}"
        )


def safe_load_json(data: str | bytes) -> Any:
    """Parse JSON only. Refuses anything that smells like an executable artifact."""
    raw = data.encode() if isinstance(data, str) else data
    risks = scan_bytes(raw)
    if risks:
        raise UnsafeArtifactError(f"not JSON; looks executable: {', '.join(risks)}")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError) as e:
        raise UnsafeArtifactError(f"not valid JSON: {e}") from e


def safe_load_json_file(path: str) -> Any:
    with open(path, "rb") as fh:
        return safe_load_json(fh.read())
