"""Forensic analysis tests: geometry, connectivity, coarsening, severity."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from honestangle.analysis import (analyze, bounding_box, centroid,
                                  connected_regions, heatmap,
                                  row_col_histograms, severity)


def make_result(rows, cols, changed_keys, block=16):
    """Build a localized result with ``changed_keys`` as (row, col) pairs."""
    blocks = []
    total = rows * cols
    for r in range(rows):
        for c in range(cols):
            blocks.append({"row": r, "col": c, "x": c * block, "y": r * block,
                           "w": block, "h": block, "matched": (r, c) not in changed_keys})
    n = len(changed_keys)
    return {
        "verdict": "TAMPERED" if 0 < n < total else "REGENERATED" if n == total else "VERIFIED",
        "blocks_total": total, "blocks_matched": total - n, "blocks_changed": n,
        "tamper_ratio": round(n / total, 6) if total else 0.0,
        "blocks": blocks, "localized": True,
    }


class TestBoundingBox(unittest.TestCase):
    def test_no_changes(self):
        self.assertIsNone(bounding_box(make_result(4, 4, set())))

    def test_single_block(self):
        bb = bounding_box(make_result(4, 4, {(1, 2)}))
        self.assertEqual((bb["x"], bb["y"], bb["w"], bb["h"], bb["area"]), (32, 16, 16, 16, 256))

    def test_two_corners(self):
        bb = bounding_box(make_result(4, 4, {(0, 0), (3, 3)}))
        self.assertEqual((bb["x"], bb["y"], bb["x1"], bb["y1"]), (0, 0, 64, 64))

    def test_partial_edge_blocks(self):
        result = make_result(2, 2, {(1, 1)}, block=16)
        result["blocks"][-1]["w"] = 6
        result["blocks"][-1]["h"] = 2
        bb = bounding_box(result)
        self.assertEqual((bb["x1"], bb["y1"]), (22, 18))


class TestConnectedRegions(unittest.TestCase):
    def test_horizontal_run_is_one_region(self):
        g = connected_regions(make_result(4, 6, {(2, 1), (2, 2), (2, 3)}))
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["blocks"], 3)
        self.assertEqual((g[0]["x"], g[0]["y"], g[0]["w"], g[0]["h"]), (16, 32, 48, 16))

    def test_diagonal_touch_is_two_regions(self):
        g = connected_regions(make_result(4, 4, {(0, 0), (1, 1)}))
        self.assertEqual(len(g), 2)

    def test_vertical_run_is_one_region(self):
        g = connected_regions(make_result(5, 5, {(1, 3), (2, 3), (3, 3)}))
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["cols"], [3])
        self.assertEqual(g[0]["rows"], [1, 2, 3])

    def test_regions_sorted_by_area_then_position(self):
        g = connected_regions(make_result(6, 6, {(0, 0), (0, 1), (5, 5), (2, 2)}))
        self.assertEqual(g[0]["blocks"], 2)
        self.assertEqual(g[1]["blocks"], 1)
        self.assertEqual((g[1]["x"], g[1]["y"]), (32, 32))

    def test_full_regeneration_is_one_region(self):
        keys = {(r, c) for r in range(4) for c in range(4)}
        g = connected_regions(make_result(4, 4, keys))
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["blocks"], 16)

    def test_empty(self):
        self.assertEqual(connected_regions(make_result(4, 4, set())), [])
        self.assertEqual(connected_regions({"localized": False, "blocks": []}), [])


class TestHistograms(unittest.TestCase):
    def test_counts_include_zero_rows(self):
        h = row_col_histograms(make_result(3, 4, {(0, 0), (0, 1), (2, 3)}))
        self.assertEqual(h["rows"], [2, 0, 1])
        self.assertEqual(h["cols"], [1, 1, 0, 1])

    def test_no_changes(self):
        h = row_col_histograms(make_result(2, 3, set()))
        self.assertEqual(h["rows"], [0, 0])
        self.assertEqual(h["cols"], [0, 0, 0])

    def test_non_localized(self):
        self.assertEqual(row_col_histograms({"localized": False}), {"rows": [], "cols": []})


class TestHeatmap(unittest.TestCase):
    def test_factor_one_matches_blocks(self):
        r = make_result(4, 4, {(0, 0)})
        cells = heatmap(r, 1)
        self.assertEqual(len(cells), 16)
        self.assertEqual(cells[0]["changed"], 1)
        self.assertTrue(all(c["ratio"] in (0.0, 1.0) for c in cells))

    def test_factor_two_merges_four(self):
        r = make_result(4, 4, {(0, 0), (0, 1), (1, 0)})
        cells = heatmap(r, 2)
        self.assertEqual(len(cells), 4)
        first = cells[0]
        self.assertEqual((first["total"], first["changed"], first["w"], first["h"]), (4, 3, 32, 32))
        self.assertEqual(first["ratio"], 0.75)

    def test_partial_edge_cell(self):
        r = make_result(3, 3, {(2, 2)}, block=16)
        cells = heatmap(r, 2)
        self.assertEqual(len(cells), 4)
        last = cells[-1]
        self.assertEqual((last["row"], last["col"], last["total"], last["changed"]), (1, 1, 1, 1))

    def test_invalid_factor(self):
        r = make_result(2, 2, set())
        for bad in (0, -1, 1.5, True, "2"):
            with self.assertRaises(ValueError):
                heatmap(r, bad)


class TestCentroid(unittest.TestCase):
    def test_symmetric_pair(self):
        c = centroid(make_result(4, 4, {(0, 0), (0, 3)}))
        self.assertEqual((c["x"], c["y"]), (32.0, 8.0))

    def test_none_when_clean(self):
        self.assertIsNone(centroid(make_result(4, 4, set())))


class TestSeverity(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(severity(make_result(3, 3, set()))["grade"], "CLEAN")

    def test_total(self):
        keys = {(r, c) for r in range(3) for c in range(3)}
        self.assertEqual(severity(make_result(3, 3, keys))["grade"], "TOTAL")

    def test_fragmentation_raises_score(self):
        one = severity(make_result(4, 4, {(1, 1), (1, 2)}))
        many = severity(make_result(4, 4, {(0, 0), (2, 2), (3, 3)}))
        self.assertGreater(many["score"], one["score"])
        self.assertEqual(many["region_count"], 3)

    def test_non_localized(self):
        self.assertEqual(severity({"verdict": "RECEIPT_INVALID", "localized": False})["grade"], "UNKNOWN")


class TestAnalyze(unittest.TestCase):
    def test_report_keys(self):
        a = analyze(make_result(4, 4, {(1, 1), (1, 2)}), factor=2)
        self.assertEqual(set(a), {"verdict", "bounding_box", "regions", "histograms",
                                  "heatmap", "centroid", "severity"})
        self.assertEqual(len(a["heatmap"]), 4)
        self.assertEqual(a["regions"][0]["blocks"], 2)

    def test_centroid_inside_bounding_box(self):
        a = analyze(make_result(5, 5, {(1, 1), (2, 3)}))
        bb, c = a["bounding_box"], a["centroid"]
        self.assertLessEqual(bb["x"], c["x"])
        self.assertGreaterEqual(bb["x"] + bb["w"], c["x"])
        self.assertLessEqual(bb["y"], c["y"])
        self.assertGreaterEqual(bb["y"] + bb["h"], c["y"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
