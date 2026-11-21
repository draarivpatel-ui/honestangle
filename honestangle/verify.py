"""Verify an image against a receipt and locate exactly what changed.

Receipts carry both a Merkle root (compact integrity proof) and the full leaf
digest list (change localization). The receipt's own SHA-256 covers the leaf
list, so edits without a matching checksum update fail receipt_intact(). The
receipt is unsigned; replacing the entire bundle and recomputing its checksums
requires comparison with a separately trusted receipt or digest.
"""
import hashlib
import re

from .analysis import analyze
from .hashing import ALGORITHMS, image_blocks, merkle_root
from .pngio import PngError, png_metadata
from .receipt import atomic_write_text, receipt_intact

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_FIELDS = ("tool", "tool_version", "algorithm", "image_sha256", "width",
                   "height", "channels", "block_size", "block_count",
                   "merkle_root", "leaf_digests", "note", "created_utc",
                   "receipt_sha256")


def _invalid(reason, blocks_total=0):
    return {
        "verdict": "RECEIPT_INVALID",
        "reason": reason,
        "blocks_total": blocks_total, "blocks_matched": 0, "blocks_changed": 0,
        "tamper_ratio": None, "blocks": [], "localized": False,
    }


def _grid_cells(width, height, block_size):
    """Leaf count implied by the committed geometry."""
    rows = -(-height // block_size)
    cols = -(-width // block_size)
    return rows, cols, rows * cols


def validate_receipt(receipt):
    """Structural validation independent of the self-integrity digest.

    Returns a list of human-readable problems. An empty list means the shape is
    sound; cryptographic soundness is checked separately by receipt_intact.
    """
    errors = []
    if not isinstance(receipt, dict):
        return ["receipt is not a JSON object"]
    for key in REQUIRED_FIELDS:
        if key not in receipt:
            errors.append("missing field: %s" % key)
    for key in ("width", "height", "channels", "block_size", "block_count"):
        v = receipt.get(key)
        if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
            errors.append("%s must be a positive integer" % key)
    ch = receipt.get("channels")
    if isinstance(ch, int) and not isinstance(ch, bool) and ch > 0 and ch not in (3, 4):
        errors.append("channels must be 3 (RGB8) or 4 (RGBA8)")
    for key in ("image_sha256", "merkle_root", "receipt_sha256"):
        v = receipt.get(key)
        if not isinstance(v, str) or not _HEX64.fullmatch(v):
            errors.append("%s must be a 64 character lowercase hex digest" % key)
    leaves = receipt.get("leaf_digests")
    if not isinstance(leaves, list) or not leaves:
        errors.append("leaf_digests must be a non-empty list")
    else:
        bad = [i for i, d in enumerate(leaves) if not isinstance(d, str) or not _HEX64.fullmatch(d)]
        if bad:
            errors.append("leaf_digests has malformed entries at %s" % bad[:8])
        if isinstance(receipt.get("block_count"), int) and len(leaves) != receipt["block_count"]:
            errors.append("block_count does not match leaf_digests length")
    w, h, bs = receipt.get("width"), receipt.get("height"), receipt.get("block_size")
    if all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (w, h, bs)):
        rows, cols, cells = _grid_cells(w, h, bs)
        bc = receipt.get("block_count")
        if isinstance(bc, int) and not isinstance(bc, bool) and bc > 0 and bc != cells:
            errors.append("block_count %d disagrees with the %dx%d grid implied by "
                          "width, height and block_size (%d)" % (bc, rows, cols, cells))
        for key, want in (("grid_rows", rows), ("grid_cols", cols)):
            v = receipt.get(key)
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v != want):
                errors.append("%s is %r but the committed geometry implies %d" % (key, v, want))
    if receipt.get("algorithm") not in ALGORITHMS:
        errors.append("unsupported algorithm: %r" % receipt.get("algorithm"))
    if receipt.get("tool") != "honestangle":
        errors.append("unexpected tool: %r" % receipt.get("tool"))
    return errors


def verify_image(image_path, receipt, receipt_was_intact=True, report=False):
    """Compare an image with a receipt's commitments, block by block.

    The receipt is validated structurally and cryptographically before any
    pixels are decoded, so a broken receipt never turns into a misleading
    TAMPERED or VERIFIED verdict. Setting ``report=True`` attaches the
    forensic analysis (regions, heatmap, centroid, severity grade).
    """
    errors = validate_receipt(receipt)
    if errors:
        return _invalid("malformed receipt: " + "; ".join(errors))
    if not receipt_was_intact or not receipt_intact(receipt):
        return _invalid("receipt self-integrity check failed; refusing to verify",
                        receipt["block_count"])
    try:
        meta = png_metadata(image_path)
        width, height, channels = meta["width"], meta["height"], meta["channels"]
    except (PngError, OSError) as exc:
        result = _invalid("cannot read image: %s" % exc, receipt["block_count"])
        result["verdict"] = "IMAGE_UNREADABLE"
        return result
    if channels is None:
        result = _invalid("cannot decode image pixels: unsupported PNG color type %d"
                          % meta["color_type"], receipt["block_count"])
        result["verdict"] = "IMAGE_UNREADABLE"
        return result
    r_w, r_h, r_ch = receipt["width"], receipt["height"], receipt["channels"]
    if (width, height, channels) != (r_w, r_h, r_ch):
        return {
            "verdict": "DIMENSIONS_MISMATCH",
            "reason": "image is %dx%d ch%d, receipt committed %dx%d ch%d"
                      % (width, height, channels, r_w, r_h, r_ch),
            "blocks_total": 0, "blocks_matched": 0, "blocks_changed": 0,
            "tamper_ratio": None, "blocks": [], "localized": False,
        }
    # The whole-file digest is a faster, independent short circuit.
    with open(image_path, "rb") as f:
        whole = hashlib.sha256(f.read()).hexdigest()
    try:
        _, leaves = image_blocks(image_path, receipt["block_size"])
    except (PngError, OSError, ValueError, MemoryError) as exc:
        result = _invalid("cannot decode image pixels: %s" % exc, receipt["block_count"])
        result["verdict"] = "IMAGE_UNREADABLE"
        return result
    committed = receipt["leaf_digests"]
    if len(leaves) != len(committed):
        return _invalid("leaf count differs from receipt commitment", len(committed))
    # Independent check: the committed leaf list must hash to the committed root
    # under the algorithm the receipt itself names.
    if merkle_root(committed, receipt["algorithm"]) != receipt["merkle_root"]:
        return _invalid("leaf digest list does not match the committed Merkle root",
                        len(committed))
    blocks = []
    changed = 0
    for leaf, digest in zip(leaves, committed):
        ok = leaf["digest"] == digest
        blocks.append({
            "row": leaf["row"], "col": leaf["col"],
            "x": leaf["x"], "y": leaf["y"], "w": leaf["w"], "h": leaf["h"],
            "matched": ok,
        })
        if not ok:
            changed += 1
    total = len(blocks)
    if changed == 0:
        verdict = "VERIFIED"
        if whole != receipt["image_sha256"]:
            return _invalid("image bytes changed outside the pixel grid", total)
    elif changed == total:
        verdict = "REGENERATED"
    else:
        verdict = "TAMPERED"
    result = {
        "verdict": verdict,
        "blocks_total": total,
        "blocks_matched": total - changed,
        "blocks_changed": changed,
        "tamper_ratio": round(changed / total, 6) if total else 0.0,
        "blocks": blocks,
        "localized": True,
        "image_sha256_now": whole,
    }
    if report:
        result["analysis"] = analyze(result)
    return result


def changed_rects(result):
    """Changed block rectangles as (x, y, w, h) for drawing."""
    if not result.get("localized"):
        return []
    return [(b["x"], b["y"], b["w"], b["h"]) for b in result["blocks"] if not b["matched"]]


def merged_rects(result):
    """Merge horizontal runs of adjacent changed blocks into wider rectangles.

    Fewer rectangles draw faster and make a surgical edit read as one shape
    instead of a row of tiles. Only blocks on the same grid row with consecutive
    columns and matching heights are merged.
    """
    if not result.get("localized"):
        return []
    by_key = {(b["row"], b["col"]): b for b in result["blocks"] if not b["matched"]}
    used = set()
    out = []
    for key in sorted(by_key):
        if key in used:
            continue
        r, c = key
        b = by_key[key]
        x, y, w, h = b["x"], b["y"], b["w"], b["h"]
        used.add(key)
        while (r, c + 1) in by_key and (r, c + 1) not in used:
            nxt = by_key[(r, c + 1)]
            if nxt["h"] != h:
                break
            w += nxt["w"]
            used.add((r, c + 1))
            c += 1
        out.append((x, y, w, h))
    return out


VERDICTS = ("VERIFIED", "TAMPERED", "REGENERATED", "DIMENSIONS_MISMATCH",
            "IMAGE_UNREADABLE", "RECEIPT_INVALID")
_RESULT_BLOCK_FIELDS = ("row", "col", "x", "y", "w", "h")


def validate_result_shape(result):
    """Structural validation for a verification result dict.

    ``report`` consumes result files that may have been written by hand or
    corrupted, so the same fail-closed discipline the receipts get applies
    here: anything structurally impossible is named, and ``analyze`` is never
    reached with it. Returns a list of problems; empty means sound.
    """
    errors = []
    if not isinstance(result, dict):
        return ["result is not a JSON object"]
    if result.get("verdict") not in VERDICTS:
        errors.append("unknown verdict: %r" % result.get("verdict"))
    if not result.get("localized"):
        return errors
    blocks = result.get("blocks")
    if not isinstance(blocks, list):
        return errors + ["localized result must carry a blocks list"]
    total = result.get("blocks_total")
    if (isinstance(total, int) and not isinstance(total, bool) and total >= 0
            and len(blocks) != total):
        errors.append("blocks_total %d does not match %d blocks" % (total, len(blocks)))
    seen = set()
    changed = 0
    for i, b in enumerate(blocks):
        if not isinstance(b, dict):
            errors.append("block %d is not an object" % i)
            continue
        for k in _RESULT_BLOCK_FIELDS:
            if not isinstance(b.get(k), int) or isinstance(b.get(k), bool):
                errors.append("block %d field %s must be an integer" % (i, k))
        for k in ("row", "col", "x", "y"):
            v = b.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v < 0:
                errors.append("block %d field %s must not be negative" % (i, k))
        if isinstance(b.get("w"), int) and b["w"] <= 0:
            errors.append("block %d has non-positive width" % i)
        if isinstance(b.get("h"), int) and b["h"] <= 0:
            errors.append("block %d has non-positive height" % i)
        if (isinstance(b.get("row"), int) and not isinstance(b.get("row"), bool)
                and isinstance(b.get("col"), int) and not isinstance(b.get("col"), bool)):
            key = (b["row"], b["col"])
            if key in seen:
                errors.append("duplicate grid position row %d col %d" % key)
            seen.add(key)
        if not isinstance(b.get("matched"), bool):
            errors.append("block %d matched must be boolean" % i)
        if b.get("matched") is False:
            changed += 1
    bc = result.get("blocks_changed")
    if (isinstance(bc, int) and not isinstance(bc, bool) and bc >= 0
            and bc != changed):
        errors.append("blocks_changed %d does not match %d unmatched blocks"
                      % (bc, changed))
    verdict = result.get("verdict")
    total = result.get("blocks_total")
    if verdict == "VERIFIED" and changed:
        errors.append("VERIFIED result contains %d changed blocks" % changed)
    elif verdict == "REGENERATED" and isinstance(total, int) and changed != total:
        errors.append("REGENERATED result has %d unchanged blocks" % (total - changed))
    elif verdict == "TAMPERED" and isinstance(total, int) and (not changed or changed == total):
        errors.append("TAMPERED result has inconsistent block counts")
    return errors


_CSV_SAFE_CELL = re.compile(r"^[=+\-@]|^[ \t]")


def _csv_cell(value):
    """Render one CSV cell; formula-triggering leading characters are neutralized.

    A cell that starts with =, +, -, @ or whitespace can be executed as a
    formula when a spreadsheet opens the file. Values are quoted and prefixed
    with an apostrophe when they match that shape, so the export is safe to
    open in Excel, Numbers or Google Sheets.
    """
    s = str(value)
    if _CSV_SAFE_CELL.search(s):
        s = "'" + s
    if '"' in s or "," in s or "\n" in s or "\r" in s:
        s = '"' + s.replace('"', '""') + '"'
    return s


def result_csv(result, path=None):
    """Deterministic CSV export of the per-block result, in scan order.

    Columns are fixed: row, col, x, y, w, h, matched (1 for a matched block,
    0 for a changed one). All values come out of the verifier's integer and
    boolean fields, so the output is byte-for-byte reproducible for the same
    result and formula-safe for spreadsheet imports. Returns the CSV text and
    also writes it to ``path`` when given, via an atomic rename.
    """
    lines = ["row,col,x,y,w,h,matched"]
    for b in (result.get("blocks") or []):
        lines.append(",".join(_csv_cell(b[k]) for k in
                              ("row", "col", "x", "y", "w", "h")) +
                     "," + _csv_cell(1 if b.get("matched") else 0))
    text = "\n".join(lines) + "\n"
    if path:
        atomic_write_text(path, text)
    return text


def result_json(result, path):
    import json
    atomic_write_text(path, json.dumps(result, indent=1) + "\n")
