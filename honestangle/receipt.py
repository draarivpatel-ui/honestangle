"""Unsigned image commitments with a self-consistency checksum.

The timestamp is supplied by the local clock, not a trusted time authority.
Keep a trusted copy of the receipt or its digest outside the editable bundle.
"""
import datetime
import json
import os
import re
import tempfile

from .hashing import (ALGORITHMS, DEFAULT_ALGORITHM, image_blocks, merkle_root,
                      sha256_hex)

TOOL_VERSION = "2.2.0"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# A receipt is a list of 64 character digests; 64 MiB holds about 800k leaves,
# far above any sane image size. Anything bigger is a malformed manifest and
# is refused before it can consume memory.
MAX_RECEIPT_BYTES = 64 * 1024 * 1024
MAX_RECEIPT_DEPTH = 64


def canonical_json(obj):
    """Stable serialization: sorted keys, no spaces, UTF-8, newline safe."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except ValueError as exc:
        if "Out of range float values" in str(exc):
            raise ValueError("non-finite numbers cannot be canonicalized") from exc
        raise


def atomic_write_text(path, text):
    """Write text to path atomically: temp file in the same directory, then rename.

    A crash between open and close can leave a truncated JSON file that a later
    load misreads as corrupt input. os.replace is atomic on POSIX, so readers
    only ever see the previous file or the complete new one.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".ha-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def create_receipt(image_path, block_size=16, note=None, extra=None):
    """Build a receipt dict for an image. Deterministic except for timestamps."""
    if not isinstance(block_size, int) or isinstance(block_size, bool) or block_size <= 0:
        raise ValueError("block_size must be a positive integer")
    meta, leaves = image_blocks(image_path, block_size)
    with open(image_path, "rb") as f:
        image_sha = sha256_hex(f.read())
    body = {
        "tool": "honestangle",
        "tool_version": TOOL_VERSION,
        "algorithm": DEFAULT_ALGORITHM,
        "image_sha256": image_sha,
        "width": meta["width"],
        "height": meta["height"],
        "channels": meta["channels"],
        "block_size": meta["block_size"],
        "block_count": len(leaves),
        "merkle_root": merkle_root(leaves),
        "leaf_digests": [leaf["digest"] for leaf in leaves],
        "note": note or "",
        "grid_rows": len({leaf["row"] for leaf in leaves}),
        "grid_cols": len({leaf["col"] for leaf in leaves}),
        "leaf_digest_sha256": sha256_hex("".join(leaf["digest"] for leaf in leaves).encode("ascii")),
    }
    if extra:
        body["extra"] = extra
    body["created_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body["receipt_sha256"] = sha256_hex(canonical_json({k: v for k, v in body.items() if k != "receipt_sha256"}).encode("utf-8"))
    return body


def receipt_intact(receipt):
    """Self-integrity check: recompute receipt_sha256 over the other fields."""
    if not isinstance(receipt, dict) or "receipt_sha256" not in receipt:
        return False
    expect = receipt["receipt_sha256"]
    rest = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    try:
        return sha256_hex(canonical_json(rest).encode("utf-8")) == expect
    except (TypeError, ValueError):
        return False


def _receipt_merkle_ok(receipt, leaves):
    """Recompute the committed root under the receipt's own algorithm."""
    algorithm = receipt.get("algorithm")
    if algorithm not in ALGORITHMS:
        return False
    try:
        return merkle_root(leaves, algorithm) == receipt.get("merkle_root")
    except (TypeError, ValueError):
        return False


def receipt_validation_errors(receipt):
    """Explain why a receipt is not intact, or return an empty list.

    Recomputes the digest and, when the leaf list itself has been replaced,
    checks the separately committed ``leaf_digest_sha256`` so the message names
    the actual tampered field instead of just saying the checksum differs.
    """
    errors = []
    if not isinstance(receipt, dict):
        return ["receipt is not a JSON object"]
    if "receipt_sha256" not in receipt:
        return ["receipt_sha256 is missing"]
    leaves = receipt.get("leaf_digests")
    if isinstance(leaves, list) and all(isinstance(d, str) and _HEX64.fullmatch(d) for d in leaves) and leaves:
        leaf_sha = sha256_hex("".join(leaves).encode("ascii"))
        if "leaf_digest_sha256" in receipt and receipt.get("leaf_digest_sha256") != leaf_sha:
            errors.append("leaf_digests were altered (leaf_digest_sha256 mismatch)")
        if receipt.get("algorithm") in ALGORITHMS and not _receipt_merkle_ok(receipt, leaves):
            errors.append("leaf_digests no longer hash to merkle_root")
    rest = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    try:
        actual = sha256_hex(canonical_json(rest).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        return ["receipt cannot be canonicalized: %s" % exc]
    if actual != receipt["receipt_sha256"]:
        errors.append("receipt_sha256 does not match the canonical body")
    return errors


def write_receipt(receipt, path):
    atomic_write_text(path, json.dumps(receipt, indent=2, sort_keys=True) + "\n")


def reject_deeply_nested_json(text, max_depth=MAX_RECEIPT_DEPTH):
    """Reject JSON whose container nesting passes the portable input boundary.

    The root object counts as depth 1. Braces and brackets inside strings do
    not count, and the check runs before json.loads so the result does not
    depend on a Python build's recursion behavior.
    """
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                raise ValueError("receipt JSON is nested too deeply")
        elif ch in "]}":
            depth = max(0, depth - 1)


def load_receipt(path):
    """Read a JSON object, bounded by file size and container depth (root is 1)."""
    size = os.path.getsize(path)
    if size > MAX_RECEIPT_BYTES:
        raise ValueError("receipt file is %d bytes, over the %d byte limit"
                         % (size, MAX_RECEIPT_BYTES))
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    reject_deeply_nested_json(text)
    try:
        obj = json.loads(text)
    except RecursionError:
        raise ValueError("receipt JSON is nested too deeply") from None
    if not isinstance(obj, dict):
        raise ValueError("receipt is not a JSON object")
    return obj


def receipt_summary(receipt):
    """Small human-readable digest of a receipt for CLI output and reports."""
    if not isinstance(receipt, dict):
        return {"intact": False}
    return {
        "tool": receipt.get("tool"),
        "tool_version": receipt.get("tool_version"),
        "algorithm": receipt.get("algorithm"),
        "image_sha256": receipt.get("image_sha256"),
        "dimensions": "%sx%s ch%s" % (receipt.get("width"), receipt.get("height"), receipt.get("channels")),
        "block_size": receipt.get("block_size"),
        "block_count": receipt.get("block_count"),
        "grid": "%sx%s" % (receipt.get("grid_rows"), receipt.get("grid_cols")),
        "merkle_root": receipt.get("merkle_root"),
        "created_utc": receipt.get("created_utc"),
        "intact": receipt_intact(receipt),
        "errors": receipt_validation_errors(receipt),
    }
