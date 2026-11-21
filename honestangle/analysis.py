"""Forensic analysis of a verification result.

The verifier says which blocks changed. This module answers the next questions a
reviewer actually asks: where are the changes concentrated, did they arrive as
one connected region or many scattered ones, and which bands of the image were
touched. Everything here is pure arithmetic over the result dict, so it works
without a browser, an image library or the original pixels.
"""

from collections import deque


def changed_blocks(result):
    """Return the changed block records in scan order."""
    if not result.get("localized"):
        return []
    return [b for b in result.get("blocks", []) if not b.get("matched", True)]


def bounding_box(result):
    """Pixel bounding box of all changed blocks, or None when nothing changed."""
    blocks = changed_blocks(result)
    if not blocks:
        return None
    x0 = min(b["x"] for b in blocks)
    y0 = min(b["y"] for b in blocks)
    x1 = max(b["x"] + b["w"] for b in blocks)
    y1 = max(b["y"] + b["h"] for b in blocks)
    return {"x": x0, "y": y0, "w": x1 - x0, "h": y1 - y0,
            "x1": x1, "y1": y1, "area": (x1 - x0) * (y1 - y0)}


def connected_regions(result):
    """Group changed blocks into 4-neighbour connected regions.

    Blocks carry explicit row and column, so adjacency is exact even when the
    grid has partial edge blocks of different widths. Returns a list of dicts
    sorted by descending area, then by top-left position for stability.
    """
    blocks = changed_blocks(result)
    if not blocks:
        return []
    by_key = {(b["row"], b["col"]): b for b in blocks}
    seen = set()
    groups = []
    for key in sorted(by_key):
        if key in seen:
            continue
        queue = deque([key])
        seen.add(key)
        members = []
        while queue:
            r, c = queue.popleft()
            b = by_key[(r, c)]
            members.append(b)
            for nr, nc in ((r - 1, c), (r + 1, c), (r, c - 1), (r, c + 1)):
                if (nr, nc) in by_key and (nr, nc) not in seen:
                    seen.add((nr, nc))
                    queue.append((nr, nc))
        x0 = min(b["x"] for b in members)
        y0 = min(b["y"] for b in members)
        x1 = max(b["x"] + b["w"] for b in members)
        y1 = max(b["y"] + b["h"] for b in members)
        groups.append({
            "blocks": len(members),
            "x": x0, "y": y0, "w": x1 - x0, "h": y1 - y0,
            "area": sum(b["w"] * b["h"] for b in members),
            "rows": sorted({b["row"] for b in members}),
            "cols": sorted({b["col"] for b in members}),
        })
    groups.sort(key=lambda g: (-g["area"], g["y"], g["x"]))
    return groups


def row_col_histograms(result):
    """Changed-block counts per grid row and grid column.

    Missing rows or columns are reported as zero, so the result always spans
    the committed grid. This is what the heat strip in the viewer draws.
    """
    blocks = result.get("blocks", []) if result.get("localized") else []
    rows = {}
    cols = {}
    for b in blocks:
        rows[b["row"]] = rows.get(b["row"], 0)
        cols[b["col"]] = cols.get(b["col"], 0)
        if not b.get("matched", True):
            rows[b["row"]] += 1
            cols[b["col"]] += 1
    max_row = max(rows) if rows else -1
    max_col = max(cols) if cols else -1
    return {
        "rows": [rows.get(i, 0) for i in range(max_row + 1)],
        "cols": [cols.get(i, 0) for i in range(max_col + 1)],
    }


def heatmap(result, factor=1):
    """Coarsen the block grid into factor-by-factor superblocks.

    Each cell records how many of its constituent blocks changed and the total
    number of blocks in the cell. Cells on the right or bottom edge can be
    partial. ``factor`` must be a positive integer.
    """
    if not isinstance(factor, int) or isinstance(factor, bool) or factor < 1:
        raise ValueError("factor must be a positive integer")
    blocks = result.get("blocks", []) if result.get("localized") else []
    cells = {}
    for b in blocks:
        key = (b["row"] // factor, b["col"] // factor)
        cell = cells.setdefault(key, {"row": key[0], "col": key[1],
                                     "changed": 0, "total": 0,
                                     "x": b["x"], "y": b["y"], "x1": b["x"], "y1": b["y"]})
        cell["total"] += 1
        cell["x"] = min(cell["x"], b["x"])
        cell["y"] = min(cell["y"], b["y"])
        cell["x1"] = max(cell["x1"], b["x"] + b["w"])
        cell["y1"] = max(cell["y1"], b["y"] + b["h"])
        if not b.get("matched", True):
            cell["changed"] += 1
    out = []
    for key in sorted(cells):
        cell = cells[key]
        cell["ratio"] = round(cell["changed"] / cell["total"], 6)
        cell["w"] = cell["x1"] - cell["x"]
        cell["h"] = cell["y1"] - cell["y"]
        del cell["x1"]
        del cell["y1"]
        out.append(cell)
    return out


def centroid(result):
    """Area-weighted center of changed pixels, or None when nothing changed."""
    blocks = changed_blocks(result)
    if not blocks:
        return None
    total = sum(b["w"] * b["h"] for b in blocks)
    cx = sum((b["x"] + b["w"] / 2.0) * b["w"] * b["h"] for b in blocks) / total
    cy = sum((b["y"] + b["h"] / 2.0) * b["w"] * b["h"] for b in blocks) / total
    return {"x": round(cx, 4), "y": round(cy, 4)}


def severity(result):
    """A stable, explainable grade for a localized result.

    VERIFIED passes. REGENERATED is the strongest failure. TAMPERED is graded
    using the tamper ratio plus a fragmentation term: many disconnected regions
    at the same ratio indicate a more scattered intervention.
    """
    verdict = result.get("verdict")
    total = result.get("blocks_total", 0)
    changed = result.get("blocks_changed", 0)
    if verdict == "VERIFIED":
        return {"grade": "CLEAN", "score": 0.0, "explanation": "every committed block matches"}
    if verdict == "REGENERATED":
        return {"grade": "TOTAL", "score": 1.0, "explanation": "all %d blocks changed" % total}
    if not result.get("localized") or not total:
        return {"grade": "UNKNOWN", "score": None, "explanation": "no localization available"}
    ratio = changed / total
    regions = connected_regions(result)
    fragmentation = min(1.0, max(0, len(regions) - 1) / max(1, changed))
    score = round(min(1.0, 0.8 * ratio + 0.2 * fragmentation), 6)
    grade = "CRITICAL" if score >= 0.7 else "MAJOR" if score >= 0.35 else "LOCAL"
    return {
        "grade": grade,
        "score": score,
        "tamper_ratio": round(ratio, 6),
        "region_count": len(regions),
        "fragmentation": round(fragmentation, 6),
        "explanation": "%d of %d blocks changed across %d connected region(s)" % (changed, total, len(regions)),
    }


def analyze(result, factor=1):
    """Single call producing the full forensic report attached to a result."""
    return {
        "verdict": result.get("verdict"),
        "bounding_box": bounding_box(result),
        "regions": connected_regions(result),
        "histograms": row_col_histograms(result),
        "heatmap": heatmap(result, factor),
        "centroid": centroid(result),
        "severity": severity(result),
    }
