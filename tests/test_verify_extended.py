"""Extended verifier tests: strict PNG parsing, receipt validation, forensics, CLI."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import zlib
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from honestangle.cli import main as cli_main
from honestangle.hashing import (audit_proof, image_blocks, leaf_digest_for_pixels,
                                 merkle_root, tamper_map, verify_proof_at)
from honestangle.pngio import PngError, png_metadata, read_png, write_png_file
from honestangle.receipt import (create_receipt, load_receipt, receipt_intact,
                                 receipt_summary, receipt_validation_errors,
                                 write_receipt)
from honestangle.scene import edit_region, gradient_scene, write_scene
from honestangle.verify import (changed_rects, merged_rects, result_json,
                                validate_receipt, verify_image)


def chunk(t, body, crc=None):
    c = zlib.crc32(t + body) & 0xFFFFFFFF if crc is None else crc
    return struct.pack(">I", len(body)) + t + body + struct.pack(">I", c)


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


class TestStrictPng(unittest.TestCase):
    def test_metadata(self):
        t = Img(70, 33)
        m = png_metadata(t.orig)
        self.assertEqual((m["width"], m["height"], m["channels"], m["bit_depth"]), (70, 33, 3, 8))
        self.assertEqual(m["chunk_types"], ["IHDR", "IDAT", "IEND"])
        self.assertEqual(m["file_bytes"], os.path.getsize(t.orig))

    def test_crc_mismatch_rejected(self):
        t = Img(4, 4)
        with open(t.orig, "rb") as f:
            data = f.read()
        # Corrupt the IEND CRC.
        bad = data[:-4] + b"\x00\x00\x00\x00"
        p = os.path.join(t.dir, "crc.png")
        Path(p).write_bytes(bad)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("CRC mismatch", str(cm.exception))

    def test_crc_can_be_skipped(self):
        from honestangle.pngio import _read_chunks
        t = Img(4, 4)
        with open(t.orig, "rb") as f:
            data = f.read()
        self.assertEqual(len(_read_chunks(data, check_crc=False)), 3)

    def test_trailing_bytes_rejected(self):
        t = Img(4, 4)
        p = os.path.join(t.dir, "trail.png")
        Path(p).write_bytes(Path(t.orig).read_bytes() + b"junk")
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("trailing", str(cm.exception))

    def test_missing_iend_rejected(self):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        raw = b"\x00" + b"\x00\x00\x00" * 2 + b"\x00" + b"\x00\x00\x00" * 2
        data = sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw))
        p = os.path.join(tempfile.mkdtemp(), "noiend.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("IEND", str(cm.exception))

    def test_duplicate_ihdr_rejected(self):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        raw = b"\x00" + b"\x00\x00\x00" * 2 + b"\x00" + b"\x00\x00\x00" * 2
        data = sig + chunk(b"IHDR", ihdr) + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
        p = os.path.join(tempfile.mkdtemp(), "dup.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("duplicate", str(cm.exception))

    def test_non_consecutive_idat_rejected(self):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        raw = b"\x00" + b"\x00\x00\x00" * 2 + b"\x00" + b"\x00\x00\x00" * 2
        comp = zlib.compress(raw)
        data = (sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", comp[:4]) +
                chunk(b"tEXt", b"k\x00v") + chunk(b"IDAT", comp[4:]) + chunk(b"IEND", b""))
        p = os.path.join(tempfile.mkdtemp(), "split.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("non-consecutive", str(cm.exception))

    def test_zero_dimension_rejected(self):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", 0, 2, 8, 2, 0, 0, 0)
        data = sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"")) + chunk(b"IEND", b"")
        p = os.path.join(tempfile.mkdtemp(), "zero.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("zero", str(cm.exception))

    def test_corrupt_zlib_rejected(self):
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        data = sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", b"not zlib") + chunk(b"IEND", b"")
        p = os.path.join(tempfile.mkdtemp(), "z.png")
        Path(p).write_bytes(data)
        with self.assertRaises(PngError) as cm:
            read_png(p)
        self.assertIn("compressed", str(cm.exception))

    def test_all_five_filter_types_round_trip(self):
        """Hand-encode each filter type and confirm the decoder matches raw pixels."""
        w, h, ch = 3, 2, 3
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        rows = [bytes(range(w * ch)), bytes(range(w * ch, 2 * w * ch))]
        for ft in range(5):
            raw = bytearray()
            for y, row in enumerate(rows):
                raw.append(ft)
                out = bytearray(row)
                for i in range(len(out)):
                    left = row[i - ch] if i >= ch else 0
                    up = rows[y - 1][i] if y else 0
                    ul = rows[y - 1][i - ch] if (y and i >= ch) else 0
                    if ft == 1:
                        pred = left
                    elif ft == 2:
                        pred = up
                    elif ft == 3:
                        pred = (left + up) >> 1
                    elif ft == 4:
                        p = left + up - ul
                        pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
                        pred = left if pa <= pb and pa <= pc else up if pb <= pc else ul
                    else:
                        pred = 0
                    out[i] = (row[i] - pred) & 0xFF
                raw.extend(out)
            data = sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")
            p = os.path.join(tempfile.mkdtemp(), "f%d.png" % ft)
            Path(p).write_bytes(data)
            _, _, _, px = read_png(p)
            self.assertEqual(px, rows[0] + rows[1], "filter %d" % ft)


class TestReceiptValidation(unittest.TestCase):
    def test_valid_receipt_has_no_errors(self):
        r = Img().receipt()
        self.assertEqual(validate_receipt(r), [])
        self.assertEqual(receipt_validation_errors(r), [])

    def test_missing_field(self):
        t = Img()
        r = t.receipt()
        del r["merkle_root"]
        self.assertTrue(any("missing field" in e for e in validate_receipt(r)))
        res = verify_image(t.orig, r)
        self.assertEqual(res["verdict"], "RECEIPT_INVALID")
        self.assertIn("missing field: merkle_root", res["reason"])

    def test_bad_hex_lengths(self):
        r = Img().receipt()
        r["leaf_digests"][0] = "abc"
        errs = validate_receipt(r)
        self.assertTrue(any("malformed" in e for e in errs))

    def test_wrong_algorithm(self):
        r = Img().receipt()
        r["algorithm"] = "md5"
        self.assertTrue(any("algorithm" in e for e in validate_receipt(r)))

    def test_block_count_mismatch(self):
        r = Img().receipt()
        r["block_count"] += 1
        self.assertTrue(any("block_count" in e for e in validate_receipt(r)))

    def test_validation_explains_leaf_tamper(self):
        r = Img().receipt()
        r["leaf_digests"][0] = "00" * 32
        errs = receipt_validation_errors(r)
        self.assertTrue(any("leaf_digest_sha256" in e for e in errs))
        self.assertTrue(any("merkle_root" in e for e in errs))
        self.assertTrue(any("receipt_sha256" in e for e in errs))

    def test_summary(self):
        r = Img().receipt()
        s = receipt_summary(r)
        self.assertTrue(s["intact"])
        self.assertEqual(s["errors"], [])
        self.assertEqual(s["block_count"], 12)

    def test_extra_fields_are_committed(self):
        r = Img().receipt()
        self.assertIn("leaf_digest_sha256", r)
        self.assertIn("grid_rows", r)
        self.assertEqual(r["grid_cols"], 4)

    def test_bad_block_size(self):
        t = Img()
        with self.assertRaises(ValueError):
            create_receipt(t.orig, block_size=0)
        with self.assertRaises(ValueError):
            create_receipt(t.orig, block_size=-4)


class TestVerifyStrict(unittest.TestCase):
    def test_report_attached(self):
        t = Img()
        edited = t.variant("e.png", [(20, 20, 8, 8)])
        res = verify_image(edited, t.receipt(), report=True)
        self.assertEqual(res["verdict"], "TAMPERED")
        a = res["analysis"]
        self.assertEqual(len(a["regions"]), 1)
        self.assertEqual(a["severity"]["grade"], "LOCAL")
        self.assertIsNotNone(a["bounding_box"])

    def test_structurally_invalid_receipt_refused(self):
        t = Img()
        r = t.receipt()
        del r["image_sha256"]
        res = verify_image(t.orig, r)
        self.assertEqual(res["verdict"], "RECEIPT_INVALID")
        self.assertIn("missing field", res["reason"])

    def test_unreadable_image(self):
        t = Img()
        p = os.path.join(t.dir, "bad.png")
        Path(p).write_bytes(b"nope")
        res = verify_image(p, t.receipt())
        self.assertEqual(res["verdict"], "IMAGE_UNREADABLE")
        self.assertIn("cannot read image", res["reason"])

    def test_missing_image(self):
        t = Img()
        res = verify_image(os.path.join(t.dir, "gone.png"), t.receipt())
        self.assertEqual(res["verdict"], "IMAGE_UNREADABLE")

    def test_whole_file_digest_committed(self):
        t = Img()
        res = verify_image(t.orig, t.receipt())
        self.assertEqual(res["image_sha256_now"], t.receipt()["image_sha256"])

    def test_same_pixels_different_container_bytes_fails(self):
        """A re-encoded PNG can have identical pixels but different file bytes."""
        t = Img()
        r = t.receipt()
        _, _, _, px = read_png(t.orig)
        p = os.path.join(t.dir, "reencoded.png")
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = struct.pack(">IIBBBBB", t.w, t.h, 8, 2, 0, 0, 0)
        raw = bytearray()
        for y in range(t.h):
            raw.append(0)
            raw.extend(px[y * t.w * 3:(y + 1) * t.w * 3])
        # Add an ancillary tEXt chunk: pixels identical, file digest different.
        data = sig + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"k\x00v") + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")
        Path(p).write_bytes(data)
        res = verify_image(p, r)
        self.assertEqual(res["verdict"], "RECEIPT_INVALID")
        self.assertIn("outside the pixel grid", res["reason"])

    def test_two_separate_edits_make_two_regions(self):
        t = Img(96, 64)
        edited = t.variant("e.png", [(2, 2, 4, 4), (70, 50, 4, 4)])
        res = verify_image(edited, t.receipt(), report=True)
        self.assertEqual(res["blocks_changed"], 2)
        self.assertEqual(len(res["analysis"]["regions"]), 2)

    def test_block_size_one(self):
        t = Img(8, 8, block=1)
        r = create_receipt(t.orig, block_size=1)
        self.assertEqual(r["block_count"], 64)
        edited = t.variant("e.png", [(3, 3, 1, 1)])
        res = verify_image(edited, r, report=True)
        self.assertEqual(res["blocks_changed"], 1)
        self.assertEqual(res["analysis"]["bounding_box"]["x"], 3)

    def test_rgba_verification(self):
        t = Img(32, 32, ch=4, block=8)
        r = t.receipt()
        edited = t.variant("e.png", [(9, 9, 2, 2)])
        res = verify_image(edited, r)
        self.assertEqual(res["verdict"], "TAMPERED")
        self.assertEqual(res["blocks_changed"], 1)


class TestRects(unittest.TestCase):
    def test_merge_horizontal_runs(self):
        t = Img(64, 64)
        edited = t.variant("e.png", [(2, 18, 40, 8)])
        res = verify_image(edited, t.receipt())
        plain = changed_rects(res)
        merged = merged_rects(res)
        self.assertEqual(len(plain), 3)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0][2], 48)

    def test_merge_keeps_separate_rows(self):
        t = Img(64, 64)
        edited = t.variant("e.png", [(2, 18, 40, 8), (2, 40, 40, 8)])
        res = verify_image(edited, t.receipt())
        self.assertEqual(len(merged_rects(res)), 2)

    def test_non_localized_returns_empty(self):
        self.assertEqual(changed_rects({"localized": False}), [])
        self.assertEqual(merged_rects({"localized": False}), [])

    def test_result_json_round_trip(self):
        t = Img()
        res = verify_image(t.orig, t.receipt(), report=True)
        p = os.path.join(t.dir, "r.json")
        result_json(res, p)
        self.assertEqual(json.loads(Path(p).read_text(encoding="utf-8"))["analysis"]["severity"]["grade"], "CLEAN")


class TestHashingExtended(unittest.TestCase):
    def test_audit_proof_trail(self):
        t = Img(64, 48)
        _, leaves = image_blocks(t.orig, 16)
        for i in range(len(leaves)):
            trail = audit_proof(leaves, i)
            self.assertTrue(trail["valid"])
            self.assertEqual(trail["computed_root"], trail["expected_root"])
            hashed = [s for s in trail["steps"] if s["sibling_side"] != "promoted"]
            self.assertEqual(len(hashed), len(trail["proof"]))
            first_node = hashlib.sha256(b"\x00" + bytes.fromhex(trail["leaf"])).hexdigest()
            self.assertEqual(trail["steps"][0]["before"], first_node)

    def test_proof_rejects_non_hex(self):
        with self.assertRaises(ValueError):
            verify_proof_at("zz", [], "00" * 32, 0)

    def test_proof_rejects_short_digest(self):
        with self.assertRaises(ValueError):
            verify_proof_at("aa" * 16, [], "00" * 32, 0)

    def test_proof_rejects_bad_index(self):
        with self.assertRaises(ValueError):
            verify_proof_at("aa" * 32, [], "00" * 32, -1)

    def test_merkle_root_rejects_bad_leaf(self):
        with self.assertRaises(ValueError):
            merkle_root(["nope"])
        with self.assertRaises(ValueError):
            merkle_root(["aa" * 32], "bogus-algorithm")

    def test_tamper_map(self):
        t = Img(64, 32)
        _, a = image_blocks(t.orig, 16)
        b = [dict(x) for x in a]
        b[3]["digest"] = "11" * 32
        self.assertEqual(tamper_map(a, b), [3])
        with self.assertRaises(ValueError):
            tamper_map(a, b[:2])

    def test_leaf_digest_for_pixels(self):
        t = Img(64, 32)
        _, _, _, px = read_png(t.orig)
        _, leaves = image_blocks(t.orig, 16)
        self.assertEqual(leaf_digest_for_pixels(px, 64, 3, 0, 0, 16, 16), leaves[0]["digest"])


class TestCli(unittest.TestCase):
    def cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(argv)
        return code, buf.getvalue()

    def test_init_verify_inspect_proof_report(self):
        t = Img(64, 48)
        receipt = os.path.join(t.dir, "r.json")
        results = os.path.join(t.dir, "res.json")
        proof = os.path.join(t.dir, "proof.json")
        report = os.path.join(t.dir, "report.json")
        code, out = self.cli(["init", t.orig, "-o", receipt, "--block", "16"])
        self.assertEqual(code, 0)
        self.assertIn("merkle root", out)
        self.assertTrue(receipt_intact(load_receipt(receipt)))

        code, out = self.cli(["verify", t.orig, "--receipt", receipt, "--json-out", results, "--merge"])
        self.assertEqual(code, 0)
        self.assertIn("verdict        : VERIFIED", out)
        self.assertIn("severity       : CLEAN", out)
        self.assertEqual(json.loads(Path(results).read_text(encoding="utf-8"))["verdict"], "VERIFIED")

        edited = t.variant("e.png", [(20, 20, 8, 8)])
        code, out = self.cli(["verify", edited, "--receipt", receipt, "--json-out", results])
        self.assertEqual(code, 1)
        self.assertIn("changed bbox", out)
        data = json.loads(Path(results).read_text(encoding="utf-8"))
        self.assertEqual(data["analysis"]["severity"]["region_count"], 1)

        code, out = self.cli(["inspect", "--receipt", receipt, "--image", t.orig])
        self.assertEqual(code, 0)
        self.assertIn("intact:          True", out)

        code, out = self.cli(["proof", "--receipt", receipt, "--index", "3", "--json-out", proof])
        self.assertEqual(code, 0)
        trail = json.loads(Path(proof).read_text(encoding="utf-8"))
        self.assertTrue(trail["valid"])
        self.assertEqual(trail["index"], 3)

        code, out = self.cli(["report", results, "--factor", "2", "--json-out", report])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(Path(report).read_text(encoding="utf-8"))["heatmap"]), 4)

    def test_verify_bad_receipt_exit_two(self):
        t = Img()
        receipt = os.path.join(t.dir, "r.json")
        self.cli(["init", t.orig, "-o", receipt])
        r = load_receipt(receipt)
        r["note"] = "edited"
        write_receipt(r, receipt)
        code, out = self.cli(["verify", t.orig, "--receipt", receipt])
        self.assertEqual(code, 2)
        self.assertIn("receipt error", out)

    def test_init_bad_block_size(self):
        t = Img()
        receipt = os.path.join(t.dir, "r.json")
        code, _ = self.cli(["init", t.orig, "-o", receipt, "--block", "0"])
        self.assertEqual(code, 3)

    def test_proof_bad_index(self):
        t = Img()
        receipt = os.path.join(t.dir, "r.json")
        self.cli(["init", t.orig, "-o", receipt])
        code, _ = self.cli(["proof", "--receipt", receipt, "--index", "999"])
        self.assertEqual(code, 3)

    def test_module_entrypoint(self):
        t = Img()
        receipt = os.path.join(t.dir, "r.json")
        res = subprocess.run([sys.executable, "-m", "honestangle.cli", "init", t.orig, "-o", receipt],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("receipt written", res.stdout)


class TestInvariants(unittest.TestCase):
    def test_grid_covers_every_pixel_once(self):
        from honestangle.hashing import block_grid
        for w, h, b in ((1, 1, 1), (7, 5, 3), (64, 48, 16), (70, 50, 16), (33, 1, 8)):
            grid = list(block_grid(w, h, b))
            area = sum(g[4] * g[5] for g in grid)
            self.assertEqual(area, w * h, (w, h, b))
            self.assertEqual(len(grid), ((h + b - 1) // b) * ((w + b - 1) // b))
            self.assertTrue(all(0 < g[4] <= b and 0 < g[5] <= b for g in grid))

    def test_block_count_matches_grid_math(self):
        import math
        for w, h, b in ((1, 1, 1), (7, 5, 3), (64, 48, 16), (70, 50, 16)):
            t = Img(w, h, block=b)
            r = create_receipt(t.orig, block_size=b)
            self.assertEqual(r["block_count"], math.ceil(w / b) * math.ceil(h / b))
            self.assertEqual(r["grid_rows"], math.ceil(h / b))
            self.assertEqual(r["grid_cols"], math.ceil(w / b))
            self.assertEqual(len(r["leaf_digests"]), r["block_count"])
            self.assertEqual(merkle_root(r["leaf_digests"]), r["merkle_root"])

    def test_every_single_block_edit_localizes_exactly_one(self):
        t = Img(48, 32, block=16)
        r = t.receipt()
        _, leaves = image_blocks(t.orig, 16)
        for leaf in leaves:
            edited = t.variant("e_%d_%d.png" % (leaf["row"], leaf["col"]),
                               [(leaf["x"], leaf["y"], 1, 1)])
            res = verify_image(edited, r, report=True)
            self.assertEqual(res["blocks_changed"], 1)
            self.assertEqual(res["analysis"]["bounding_box"]["x"], leaf["x"])
            self.assertEqual(res["analysis"]["bounding_box"]["y"], leaf["y"])

    def test_many_block_sizes_agree_on_verified(self):
        t = Img(37, 29)
        for b in (1, 2, 3, 5, 8, 16, 32, 64):
            r = create_receipt(t.orig, block_size=b)
            self.assertEqual(verify_image(t.orig, r)["verdict"], "VERIFIED")

    def test_receipt_deterministic_except_timestamp(self):
        t = Img()
        a = create_receipt(t.orig, block_size=8)
        b = create_receipt(t.orig, block_size=8)
        self.assertEqual({k: v for k, v in a.items() if k != "created_utc"},
                         {k: v for k, v in b.items() if k != "created_utc"})

    def test_receipt_sha_covers_every_field(self):
        t = Img()
        r = t.receipt()
        for key in ("note", "width", "leaf_digests", "grid_rows", "leaf_digest_sha256", "created_utc"):
            copy = dict(r)
            copy[key] = "tampered" if key in ("note", "created_utc") else (copy[key] + 1 if isinstance(copy[key], int) else "x")
            self.assertFalse(receipt_intact(copy), key)

    def test_leaves_are_sha256_of_exact_block_bytes(self):
        t = Img(37, 29, block=7)
        _, _, _, px = read_png(t.orig)
        _, leaves = image_blocks(t.orig, 7)
        for leaf in leaves:
            raw = b"".join(px[((leaf["y"] + dy) * t.w + leaf["x"]) * 3:
                              ((leaf["y"] + dy) * t.w + leaf["x"] + leaf["w"]) * 3]
                           for dy in range(leaf["h"]))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), leaf["digest"])

    def test_complementary_edits_sum_to_full_regeneration(self):
        t = Img(48, 48, block=16)
        r = t.receipt()
        # Half-plane edits aligned to the 16px grid touch disjoint block columns.
        a = t.variant("a.png", [(0, 0, 16, 48)])
        b = t.variant("b.png", [(16, 0, 32, 48)])
        both = t.variant("both.png", [(0, 0, 48, 48)])
        ra, rb, rboth = (verify_image(p, r) for p in (a, b, both))
        self.assertEqual(len(set([b["x"] for b in verify_image(a, r)["blocks"] if not b["matched"]]) &
                             set([b["x"] for b in verify_image(b, r)["blocks"] if not b["matched"]])), 0)
        self.assertEqual(ra["blocks_changed"] + rb["blocks_changed"], rboth["blocks_changed"])
        self.assertEqual(rboth["verdict"], "REGENERATED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
