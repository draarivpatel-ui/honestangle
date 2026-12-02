"""Edge case and IO hardening tests.

Non-power-of-2 localization, atomic file writes, fail-closed manifest loading,
bounded PNG decompression, grid-math receipt validation and the CSV export.
"""
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from honestangle.cli import main as cli_main
from honestangle.hashing import image_blocks
from honestangle.pngio import PngError, read_png, write_png_file
from honestangle.receipt import (MAX_RECEIPT_BYTES, atomic_write_text,
                                 create_receipt, load_receipt, receipt_intact,
                                 write_receipt)
from honestangle.scene import edit_region, write_scene
from honestangle.verify import (result_csv, result_json, validate_receipt,
                                validate_result_shape, verify_image)


def chunk(t, body, crc=None):
    c = zlib.crc32(t + body) & 0xFFFFFFFF if crc is None else crc
    return struct.pack(">I", len(body)) + t + body + struct.pack(">I", c)


def png_bytes(w, h, pixels, channels=3, extra_chunks=(), idat_override=None):
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2 if channels == 3 else 6, 0, 0, 0)
    raw = bytearray()
    stride = w * channels
    for y in range(h):
        raw.append(0)
        raw.extend(pixels[y * stride:(y + 1) * stride])
    idat = idat_override if idat_override is not None else zlib.compress(bytes(raw))
    parts = [sig, chunk(b"IHDR", ihdr)]
    parts.extend(extra_chunks)
    parts.append(chunk(b"IDAT", idat))
    parts.append(chunk(b"IEND", b""))
    return b"".join(parts)


class Img:
    def __init__(self, w=64, h=48, ch=3, block=16):
        self.dir = tempfile.mkdtemp()
        self.orig = os.path.join(self.dir, "orig.png")
        write_scene(self.orig, w, h, ch)
        self.w, self.h, self.ch, self.block = w, h, ch, block

    def variant(self, name, edits):
        _, _, _, px = read_png(self.orig)
        for x0, y0, ww, hh in edits:
            px = edit_region(px, self.w, self.h, self.ch, x0, y0, ww, hh)
        p = os.path.join(self.dir, name)
        write_png_file(p, self.w, self.h, self.ch, px)
        return p

    def receipt(self):
        return create_receipt(self.orig, block_size=self.block)


class TestOddShapeLocalization(unittest.TestCase):
    def test_single_pixel_in_partial_edge_block(self):
        """A 1px edit inside a partial edge block localizes to that block."""
        t = Img(37, 29, block=16)  # cols: 16,16,5 ; rows: 16,13
        r = t.receipt()
        _, leaves = image_blocks(t.orig, 16)
        last = leaves[-1]
        self.assertEqual((last["w"], last["h"]), (5, 13))
        edited = t.variant("e.png", [(36, 28, 1, 1)])
        res = verify_image(edited, r, report=True)
        self.assertEqual(res["verdict"], "TAMPERED")
        self.assertEqual(res["blocks_changed"], 1)
        bb = res["analysis"]["bounding_box"]
        self.assertEqual((bb["x"], bb["y"], bb["w"], bb["h"]), (32, 16, 5, 13))

    def test_every_block_on_odd_grid(self):
        """Every block on a non-power-of-2 grid localizes exactly itself."""
        t = Img(37, 29, block=16)
        r = t.receipt()
        _, leaves = image_blocks(t.orig, 16)
        for leaf in leaves:
            edited = t.variant("e_%d.png" % (leaf["row"] * 16 + leaf["col"]),
                               [(leaf["x"], leaf["y"], 1, 1)])
            res = verify_image(edited, r)
            self.assertEqual(res["blocks_changed"], 1,
                             "leaf %s" % leaf)
            bad = [b for b in res["blocks"] if not b["matched"]][0]
            self.assertEqual((bad["row"], bad["col"]), (leaf["row"], leaf["col"]))

    def test_multi_block_edit_odd_grid(self):
        t = Img(37, 29, block=16)
        r = t.receipt()
        edited = t.variant("e.png", [(10, 10, 20, 12)])  # spans 2x2 blocks + partials
        res = verify_image(edited, r)
        self.assertGreaterEqual(res["blocks_changed"], 4)
        self.assertLess(res["blocks_changed"], res["blocks_total"])

    def test_block_bigger_than_image(self):
        t = Img(5, 3, block=64)
        r = t.receipt()
        self.assertEqual(r["block_count"], 1)
        edited = t.variant("e.png", [(0, 0, 1, 1)])
        self.assertEqual(verify_image(edited, r)["verdict"], "REGENERATED")

    def test_one_pixel_image(self):
        t = Img(1, 1, block=16)
        r = t.receipt()
        self.assertEqual(r["block_count"], 1)
        self.assertEqual(verify_image(t.orig, r)["verdict"], "VERIFIED")

    def test_block_size_one_on_odd_dims(self):
        t = Img(11, 7, block=1)
        r = t.receipt()
        self.assertEqual(r["block_count"], 77)
        edited = t.variant("e.png", [(10, 6, 1, 1)])
        res = verify_image(edited, r)
        self.assertEqual(res["blocks_changed"], 1)
        self.assertEqual(res["blocks"][76]["matched"], False)

    def test_rgba_odd_dims(self):
        t = Img(33, 17, ch=4, block=8)
        r = t.receipt()
        edited = t.variant("e.png", [(32, 16, 1, 1)])
        res = verify_image(edited, r)
        self.assertEqual(res["verdict"], "TAMPERED")
        self.assertEqual(res["blocks_changed"], 1)


class TestAtomicWrites(unittest.TestCase):
    def test_atomic_write_leaves_no_temp(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "out.json")
        atomic_write_text(p, '{"a": 1}\n')
        self.assertEqual(json.loads(Path(p).read_text()), {"a": 1})
        self.assertEqual([f for f in os.listdir(d) if ".ha-" in f], [])

    def test_atomic_write_overwrites_cleanly(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "out.txt")
        atomic_write_text(p, "first")
        atomic_write_text(p, "second")
        self.assertEqual(Path(p).read_text(), "second")

    def test_write_receipt_roundtrip_atomic(self):
        t = Img(32, 32)
        r = t.receipt()
        p = os.path.join(t.dir, "r.json")
        write_receipt(r, p)
        self.assertEqual(load_receipt(p), r)
        self.assertEqual([f for f in os.listdir(t.dir) if ".ha-" in f], [])

    def test_result_json_atomic(self):
        t = Img(32, 32)
        res = verify_image(t.orig, t.receipt())
        p = os.path.join(t.dir, "res.json")
        result_json(res, p)
        self.assertEqual(json.loads(Path(p).read_text())["verdict"], "VERIFIED")


class TestFailClosedLoad(unittest.TestCase):
    def test_load_receipt_rejects_non_object(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "r.json")
        Path(p).write_text('["not", "a", "dict"]')
        with self.assertRaises(ValueError):
            load_receipt(p)

    def test_load_receipt_rejects_malformed_json(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "r.json")
        Path(p).write_text("{truncated")
        with self.assertRaises(ValueError):
            load_receipt(p)

    def test_load_receipt_enforces_size_cap(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "r.json")
        Path(p).write_bytes(b" " * 2048)
        with mock.patch("honestangle.receipt.MAX_RECEIPT_BYTES", 1024):
            with self.assertRaises(ValueError) as cm:
                load_receipt(p)
        self.assertIn("over the", str(cm.exception))
        # The real constant still loads a normal receipt.
        t = Img(16, 16)
        rp = os.path.join(t.dir, "r.json")
        write_receipt(t.receipt(), rp)
        self.assertEqual(MAX_RECEIPT_BYTES, 64 * 1024 * 1024)
        self.assertTrue(receipt_intact(load_receipt(rp)))

    def test_cli_verify_rejects_non_object_receipt(self):
        t = Img(16, 16)
        rp = os.path.join(t.dir, "r.json")
        Path(rp).write_text("[1, 2]")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["verify", t.orig, "--receipt", rp])
        self.assertEqual(code, 3)


class TestBoundedDecompress(unittest.TestCase):
    def test_oversized_payload_rejected(self):
        d = tempfile.mkdtemp()
        w, h, ch = 4, 4, 3
        real_px = bytes(w * h * ch)
        raw = bytearray()
        for y in range(h + 4):  # inflate past the declared height
            raw.append(0)
            raw.extend(real_px[:w * ch])
        data = png_bytes(w, h, real_px, ch, idat_override=zlib.compress(bytes(raw)))
        p = os.path.join(d, "big.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError):
            read_png(p)

    def test_truncated_zlib_stream_rejected(self):
        d = tempfile.mkdtemp()
        w, h, ch = 4, 4, 3
        real_px = bytes(w * h * ch)
        raw = bytearray()
        for y in range(h):
            raw.append(0)
            raw.extend(real_px[:w * ch])
        comp = zlib.compress(bytes(raw))
        data = png_bytes(w, h, real_px, ch, idat_override=comp[:len(comp) - 3])
        p = os.path.join(d, "trunc.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError):
            read_png(p)

    def test_trailing_zlib_garbage_rejected(self):
        d = tempfile.mkdtemp()
        w, h, ch = 4, 4, 3
        real_px = bytes(w * h * ch)
        data = png_bytes(w, h, real_px, ch,
                         idat_override=zlib.compress(b"") + b"junk")
        p = os.path.join(d, "trail.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError):
            read_png(p)


class TestGridMathValidation(unittest.TestCase):
    def test_block_count_must_match_geometry(self):
        r = Img(64, 64).receipt()
        r["block_count"] = 15  # geometry says 16
        r["leaf_digests"] = r["leaf_digests"][:15]
        errs = validate_receipt(r)
        self.assertTrue(any("disagrees with the" in e for e in errs), errs)

    def test_grid_fields_must_match_geometry(self):
        r = Img(64, 64).receipt()
        r["grid_rows"] = 9
        errs = validate_receipt(r)
        self.assertTrue(any("grid_rows" in e for e in errs))

    def test_missing_grid_fields_are_allowed(self):
        """Receipts written before grid fields existed still validate."""
        r = Img(64, 64).receipt()
        del r["grid_rows"]
        del r["grid_cols"]
        self.assertEqual(validate_receipt(r), [])

    def test_channels_outside_supported_set(self):
        r = Img(64, 64).receipt()
        r["channels"] = 1
        errs = validate_receipt(r)
        self.assertTrue(any("channels" in e for e in errs))


class TestCsvExport(unittest.TestCase):
    def test_csv_header_and_rows(self):
        t = Img(32, 16)
        res = verify_image(t.orig, t.receipt())
        text = result_csv(res)
        lines = text.strip().split("\n")
        self.assertEqual(lines[0], "row,col,x,y,w,h,matched")
        self.assertEqual(len(lines), res["blocks_total"] + 1)
        self.assertTrue(all(l.endswith(",1") for l in lines[1:]))

    def test_csv_marks_changed_blocks_zero(self):
        t = Img(32, 16)
        edited = t.variant("e.png", [(0, 0, 4, 4)])
        res = verify_image(edited, t.receipt())
        lines = result_csv(res).strip().split("\n")
        self.assertTrue(lines[1].endswith(",0"))
        self.assertTrue(lines[2].endswith(",1"))

    def test_csv_deterministic(self):
        t = Img(32, 16)
        res = verify_image(t.orig, t.receipt())
        self.assertEqual(result_csv(res), result_csv(res))

    def test_csv_formula_safe(self):
        t = Img(32, 16)
        res = verify_image(t.orig, t.receipt())
        for line in result_csv(res).strip().split("\n"):
            for cell in line.split(","):
                self.assertNotRegex(cell, r"^[=+\-@ \t]")

    def test_csv_written_atomically_to_disk(self):
        t = Img(32, 16)
        res = verify_image(t.orig, t.receipt())
        p = os.path.join(t.dir, "out.csv")
        result_csv(res, p)
        self.assertEqual(Path(p).read_text(), result_csv(res))
        self.assertEqual([f for f in os.listdir(t.dir) if ".ha-" in f], [])

    def test_cli_csv_out(self):
        t = Img(32, 16)
        rp = os.path.join(t.dir, "r.json")
        cp = os.path.join(t.dir, "res.csv")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["init", t.orig, "-o", rp])
        self.assertEqual(code, 0)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["verify", t.orig, "--receipt", rp, "--csv-out", cp])
        self.assertEqual(code, 0)
        lines = Path(cp).read_text().strip().split("\n")
        self.assertEqual(lines[0], "row,col,x,y,w,h,matched")
        self.assertEqual(len(lines), 3)


class TestResultShapeValidation(unittest.TestCase):
    """report and the viewer share a fail-closed contract for result JSON."""

    def valid(self):
        return {
            "verdict": "TAMPERED", "blocks_total": 2, "blocks_matched": 1,
            "blocks_changed": 1, "tamper_ratio": 0.5, "localized": True,
            "blocks": [
                {"row": 0, "col": 0, "x": 0, "y": 0, "w": 8, "h": 8, "matched": True},
                {"row": 0, "col": 1, "x": 8, "y": 0, "w": 8, "h": 8, "matched": False},
            ],
        }

    def test_valid_result_passes(self):
        self.assertEqual(validate_result_shape(self.valid()), [])

    def test_overlapping_pixel_tiles_rejected(self):
        r = self.valid()
        r["blocks"][1]["x"] = 4
        errs = validate_result_shape(r)
        self.assertTrue(any("pixel coverage" in e for e in errs), errs)

    def test_nonzero_pixel_origin_rejected(self):
        r = self.valid()
        r["blocks"][0]["x"] = 2
        errs = validate_result_shape(r)
        self.assertTrue(any("pixel coverage" in e for e in errs), errs)

    def test_non_object_rejected(self):
        self.assertTrue(validate_result_shape([1, 2, 3]))
        self.assertTrue(validate_result_shape("x"))

    def test_unknown_verdict_named(self):
        r = self.valid()
        r["verdict"] = "MAYBE"
        errs = validate_result_shape(r)
        self.assertTrue(any("verdict" in e for e in errs))

    def test_missing_blocks_rejected(self):
        r = self.valid()
        del r["blocks"]
        self.assertTrue(validate_result_shape(r))

    def test_count_mismatch_named(self):
        r = self.valid()
        r["blocks_total"] = 9
        self.assertTrue(any("blocks_total" in e for e in validate_result_shape(r)))

    def test_changed_count_mismatch_named(self):
        r = self.valid()
        r["blocks_changed"] = 0
        self.assertTrue(any("blocks_changed" in e for e in validate_result_shape(r)))

    def test_non_integer_geometry_named(self):
        r = self.valid()
        r["blocks"][0]["x"] = 0.5
        self.assertTrue(validate_result_shape(r))

    def test_zero_sized_block_named(self):
        r = self.valid()
        r["blocks"][0]["w"] = 0
        self.assertTrue(any("width" in e for e in validate_result_shape(r)))

    def test_duplicate_grid_position_named(self):
        r = self.valid()
        r["blocks"][1]["col"] = 0
        errs = validate_result_shape(r)
        self.assertTrue(any("duplicate" in e for e in errs))

    def test_non_boolean_matched_named(self):
        r = self.valid()
        r["blocks"][0]["matched"] = 1
        self.assertTrue(any("matched" in e for e in validate_result_shape(r)))

    def test_report_refuses_malformed_results(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "bad.json")
        Path(p).write_text('{"verdict": "TAMPERED", "localized": true, '
                           '"blocks": [{"matched": false}]}')
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["report", p])
        self.assertEqual(code, 3)

    def test_report_accepts_real_results(self):
        t = Img(32, 16)
        edited = t.variant("e.png", [(0, 0, 4, 4)])
        res = verify_image(edited, t.receipt())
        p = os.path.join(t.dir, "res.json")
        result_json(res, p)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["report", p])
        self.assertEqual(code, 0)
        self.assertIn('"verdict"', buf.getvalue())

    def test_proof_refuses_self_consistent_garbage_leaves(self):
        """An intact receipt whose leaves are garbage fails closed at proof."""
        t = Img(16, 16)
        r = t.receipt()
        r["leaf_digests"] = ["not-hex!"] * len(r["leaf_digests"])
        from honestangle.receipt import canonical_json, sha256_hex as sh
        rest = {k: v for k, v in r.items() if k != "receipt_sha256"}
        r["receipt_sha256"] = sh(canonical_json(rest).encode("utf-8"))
        rp = os.path.join(t.dir, "r.json")
        write_receipt(r, rp)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["proof", "--receipt", rp, "--index", "0"])
        self.assertEqual(code, 2)

    def test_verify_exits_two_on_self_consistent_bad_geometry(self):
        """An intact receipt whose grid math is wrong is receipt-invalid (2)."""
        t = Img(16, 16)
        r = t.receipt()
        r["block_count"] = 999
        from honestangle.receipt import canonical_json, sha256_hex as sh
        rest = {k: v for k, v in r.items() if k != "receipt_sha256"}
        r["receipt_sha256"] = sh(canonical_json(rest).encode("utf-8"))
        rp = os.path.join(t.dir, "r.json")
        write_receipt(r, rp)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["verify", t.orig, "--receipt", rp])
        self.assertEqual(code, 2)
        self.assertIn("RECEIPT_INVALID", buf.getvalue())

    def test_unsupported_color_type_is_unreadable_not_mismatched(self):
        """A grayscale PNG cannot be decoded, so it is IMAGE_UNREADABLE."""
        t = Img(16, 16)
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 0, 0, 0, 0))
        raw = b"".join(b"\x00" + b"\x80" * 16 for _ in range(16))
        data = sig + ihdr + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
        p = os.path.join(t.dir, "gray.png")
        Path(p).write_bytes(data)
        res = verify_image(p, t.receipt())
        self.assertEqual(res["verdict"], "IMAGE_UNREADABLE")
        self.assertIn("color type", res["reason"])


class TestDecompressionBomb(unittest.TestCase):
    """A tiny file must not declare a multi-gigabyte raster."""

    def bomb(self, w, h, color=2):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, color, 0, 0, 0))
        return sig + ihdr + chunk(b"IDAT", zlib.compress(b"\x00")) + chunk(b"IEND", b"")

    def test_max_dimension_image_rejected_before_allocating(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "bomb.png")
        Path(p).write_bytes(self.bomb(65535, 65535, 6))
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("pixel limit", str(cm.exception))

    def test_metadata_still_reads_a_huge_header(self):
        """png_metadata never allocates pixels, so it stays usable."""
        d = tempfile.mkdtemp()
        p = os.path.join(d, "bomb.png")
        Path(p).write_bytes(self.bomb(65535, 65535, 6))
        from honestangle.pngio import png_metadata
        meta = png_metadata(p)
        self.assertEqual(meta["width"], 65535)

    def test_iend_body_rejected(self):
        d = tempfile.mkdtemp()
        w, h, ch = 4, 4, 3
        px = bytes(w * h * ch)
        raw = bytearray()
        for y in range(h):
            raw.append(0)
            raw.extend(px[:w * ch])
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        data = (sig + ihdr + chunk(b"IDAT", zlib.compress(bytes(raw))) +
                chunk(b"IEND", b"junk"))
        p = os.path.join(d, "iend.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("IEND", str(cm.exception))


class TestInputRobustness(unittest.TestCase):
    def test_deeply_nested_json_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "deep.json"
            for text in ('{"a":' * 6000 + "0" + "}" * 6000,
                         '{"a":' + "[" * 64 + "0" + "]" * 64 + "}"):
                with self.subTest(length=len(text)):
                    p.write_text(text, encoding="utf-8")
                    err = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        code = cli_main(["inspect", "--receipt", str(p)])
                    self.assertEqual(code, 3)
                    self.assertIn("receipt JSON is nested too deeply", err.getvalue())

            note = '"\\' + "{[" * 64 + '\\"' + "]}" * 64 + "\\"
            value = note
            for _ in range(63):
                value = [value]
            p.write_text(json.dumps({"a": value}), encoding="utf-8")
            self.assertEqual(load_receipt(p), {"a": value})

    def test_init_unwritable_output_is_a_clean_error(self):
        t = Img(16, 16)
        buf = io.StringIO()
        with redirect_stderr(buf):
            code = cli_main(["init", t.orig, "-o",
                             os.path.join(t.dir, "no_such_dir", "r.json")])
        self.assertEqual(code, 3)
        self.assertIn("cannot write", buf.getvalue())

    def test_verify_unwritable_json_out_is_a_clean_error(self):
        t = Img(16, 16)
        rp = os.path.join(t.dir, "r.json")
        write_receipt(t.receipt(), rp)
        buf = io.StringIO()
        with redirect_stderr(buf):
            code = cli_main(["verify", t.orig, "--receipt", rp,
                             "--json-out", os.path.join(t.dir, "nope", "o.json")])
        self.assertEqual(code, 3)

    def test_report_deeply_nested_json_is_a_clean_error(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "deep.json")
        Path(p).write_text('{"a":' * 6000 + "0" + "}" * 6000)
        buf = io.StringIO()
        with redirect_stderr(buf):
            code = cli_main(["report", p])
        self.assertEqual(code, 3)

    def test_canonical_json_rejects_non_finite_numbers(self):
        from honestangle.receipt import canonical_json
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError) as cm:
                canonical_json({"x": bad})
            self.assertIn("non-finite", str(cm.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
