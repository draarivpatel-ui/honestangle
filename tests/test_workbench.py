"""Workbench expansion tests: deterministic vectors, adversarial proofs and IO.

These tests pin the sha256-block-merkle-v2 construction against fixed vectors
that the browser workbench (demo/index.html) reproduces in pure JavaScript,
and cover the forgery, malformed-input and end-to-end verification paths the
browser lab simulates.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from honestangle.hashing import (ALG_V1, ALG_V2, LEAF_PREFIX, NODE_PREFIX,
                                 ROOT_PREFIX, audit_proof, block_grid,
                                 image_blocks, merkle_proof, merkle_root,
                                 sha256_hex, verify_proof_at)
from honestangle.pngio import PngError, read_png, write_png_file
from honestangle.receipt import (canonical_json, create_receipt, load_receipt,
                                 receipt_intact, receipt_validation_errors,
                                 write_receipt)
from honestangle.scene import edit_region, write_scene
from honestangle.verify import (changed_rects, merged_rects, result_csv,
                                result_json, validate_receipt,
                                validate_result_shape, verify_image, _csv_cell)

H = hashlib.sha256
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def hexs(i):
    return ("%02x" % i) * 32


def make_leaves(n):
    return [hexs(i + 1) for i in range(n)]


V2_ROOTS = {
    1: "897021e5a109ff0c5c179124735e3ef308434ab61c62b5efb574cc691508d01b",
    2: "f8469ba0a5d4c5e4a0cc397ef6570b30ce87de42b8e415d78013c32895454343",
    3: "b2c90849dd38eb59925d664f429727e48cf644aec67f1f9030733cf035f99df8",
    4: "6e7887b61b83d474f4f50b2df3d3e1133faf286c8270cb4f78a50f8d3c346723",
    5: "0cef9e71577493f64e4991b60cf88456d5a112808c0cea62ad1195e2a6eb9779",
    7: "13bb83909d919b17f2a180b314aedad1ef968a29f2f986d37a5ded6039d66c54",
    8: "b74a7ffcd6d0220ede2dbc31715a2f93bab4530a9cf6da6d8cc12255ce5ebd4c",
    13: "03be79f5646dfc91eaea002c0ed9ac1736ef2354034b8371551f32860a8d3001",
    16: "b3319727b2361235364e2f86c587727e9721cc9131bede049d0e227b000abae5",
}


class TempImg:
    def __init__(self, w=96, h=64, ch=3, block=16):
        self.dir = tempfile.mkdtemp()
        self.orig = os.path.join(self.dir, "orig.png")
        write_scene(self.orig, w, h, ch)
        self.w, self.h, self.ch, self.block = w, h, ch, block

    def edited(self, x0=24, y0=16, w=32, h=16, name="edit.png"):
        _, _, _, px = read_png(self.orig)
        out = os.path.join(self.dir, name)
        write_png_file(out, self.w, self.h, self.ch,
                       edit_region(px, self.w, self.h, self.ch, x0, y0, w, h))
        return out

    def drifted(self, name="drift.png"):
        _, _, _, px = read_png(self.orig)
        out = os.path.join(self.dir, name)
        write_png_file(out, self.w, self.h, self.ch,
                       bytes(((v * 3 + 17) % 256) if i % self.ch != 3 else v
                             for i, v in enumerate(px)))
        return out

    def cropped(self, nw=64, nh=48, name="crop.png"):
        _, _, _, px = read_png(self.orig)
        out = os.path.join(self.dir, name)
        stride = self.w * self.ch
        buf = bytearray()
        for y in range(nh):
            buf.extend(px[y * stride:y * stride + nw * self.ch])
        write_png_file(out, nw, nh, self.ch, bytes(buf))
        return out


def sealed_receipt(body):
    body["receipt_sha256"] = sha256_hex(
        canonical_json({k: v for k, v in body.items()
                        if k != "receipt_sha256"}).encode("utf-8"))
    return body


KAT_BODY = {
    "tool": "honestangle", "tool_version": "2.2.0",
    "algorithm": "sha256-block-merkle-v2",
    "image_sha256": hexs(9), "width": 128, "height": 128, "channels": 4,
    "block_size": 16, "block_count": 64, "merkle_root": hexs(8),
    "leaf_digests": [hexs(1), hexs(2)], "note": "lab",
    "grid_rows": 8, "grid_cols": 8, "leaf_digest_sha256": hexs(7),
    "created_utc": "2026-01-01T00:00:00Z",
}


class TestDeterministicVectors(unittest.TestCase):
    """Known-answer vectors shared byte-for-byte with the browser workbench."""

    def test_v2_root_vector_sizes(self):
        self.assertEqual(sorted(V2_ROOTS), [1, 2, 3, 4, 5, 7, 8, 13, 16])

    def test_v2_root_vectors(self):
        for n, want in V2_ROOTS.items():
            with self.subTest(n=n):
                self.assertEqual(merkle_root(make_leaves(n), ALG_V2), want)

    def test_v2_leaf_domain_prefix(self):
        digest = bytes.fromhex(hexs(7))
        leaf = H(LEAF_PREFIX + digest).hexdigest()
        self.assertNotEqual(merkle_root([hexs(7)], ALG_V2), leaf)
        self.assertNotEqual(merkle_root([hexs(7)], ALG_V2), hexs(7))

    def test_v2_root_wraps_count(self):
        inner = H(NODE_PREFIX + H(LEAF_PREFIX + bytes.fromhex(hexs(1))).digest()
                  + H(LEAF_PREFIX + bytes.fromhex(hexs(2))).digest()).digest()
        want = H(ROOT_PREFIX + inner + struct.pack(">Q", 2)).hexdigest()
        self.assertEqual(merkle_root(make_leaves(2), ALG_V2), want)

    def test_proof_vector_eight_leaf_index3(self):
        leaves = make_leaves(8)
        self.assertEqual(
            merkle_proof(leaves, 3, ALG_V2),
            ["acaa04663a8547a2f70c60cc18f9378796b13c4f9a08f70d6adae662365b30c6",
             "3a066e0f40c6a1981ebfa60d2411625d0517ae22c2fc8c7c1784ff8a75c78565",
             "1ac06aae7531b697dd4236271b4e18b81b934b28648c4fe6d209c8b6e7285486"])

    def test_proof_vector_seven_leaf_index6(self):
        leaves = make_leaves(7)
        self.assertEqual(
            merkle_proof(leaves, 6, ALG_V2),
            ["a6bf7b40c355ed607815942778b35895a110c721a83acfc94ba1240488aec64a",
             "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2"])

    def test_proof_vector_seven_leaf_index4(self):
        leaves = make_leaves(7)
        self.assertEqual(
            merkle_proof(leaves, 4, ALG_V2),
            ["511c6562982c9bfa05ba4145ca5f2bba85a11a178a4131b5cebde26dd9ffe704",
             "0a958d726efea0a71eb66b07c78738717b22d1fbd44756e82803a5ed461e13f9",
             "3b3c0ce45d11517a54300a196b61497c4165150d72b7782a4548e3984da771b2"])

    def test_promoted_tail_proof_is_shorter(self):
        leaves = make_leaves(7)
        self.assertLess(len(merkle_proof(leaves, 6, ALG_V2)),
                        len(merkle_proof(leaves, 4, ALG_V2)))

    def test_audit_proof_promoted_steps(self):
        trail = audit_proof(make_leaves(7), 6, algorithm=ALG_V2)
        promoted = [s for s in trail["steps"] if s["sibling_side"] == "promoted"]
        self.assertTrue(promoted)
        for s in promoted:
            self.assertIsNone(s["sibling"])
            self.assertEqual(s["before"], s["after"])

    def test_audit_proof_chain_is_continuous(self):
        trail = audit_proof(make_leaves(13), 9, algorithm=ALG_V2)
        steps = trail["steps"]
        for i in range(1, len(steps)):
            self.assertEqual(steps[i]["before"], steps[i - 1]["after"])
        self.assertTrue(trail["valid"])
        self.assertEqual(trail["computed_root"], trail["expected_root"])

    def test_every_index_verifies_power_of_two(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        for i in range(8):
            self.assertTrue(verify_proof_at(leaves[i], merkle_proof(leaves, i, ALG_V2),
                                            root, i, 8, ALG_V2), "leaf %d" % i)

    def test_every_index_verifies_odd_and_prime_sizes(self):
        for n in (1, 3, 5, 7, 9, 11, 13, 17, 31):
            leaves = make_leaves(n)
            root = merkle_root(leaves, ALG_V2)
            for i in range(n):
                self.assertTrue(
                    verify_proof_at(leaves[i], merkle_proof(leaves, i, ALG_V2),
                                    root, i, n, ALG_V2), "n=%d leaf=%d" % (n, i))

    def test_single_leaf_has_empty_proof(self):
        self.assertEqual(merkle_proof(make_leaves(1), 0, ALG_V2), [])
        leaves = make_leaves(1)
        self.assertTrue(verify_proof_at(leaves[0], [], merkle_root(leaves, ALG_V2),
                                        0, 1, ALG_V2))

    def test_canonical_json_matches_browser_vector(self):
        self.assertEqual(
            canonical_json(KAT_BODY),
            '{"algorithm":"sha256-block-merkle-v2","block_count":64,"block_size":16,'
            '"channels":4,"created_utc":"2026-01-01T00:00:00Z","grid_cols":8,'
            '"grid_rows":8,"height":128,"image_sha256":"' + hexs(9) + '",'
            '"leaf_digest_sha256":"' + hexs(7) + '","leaf_digests":'
            '["' + hexs(1) + '","' + hexs(2) + '"],"merkle_root":"' + hexs(8) + '",'
            '"note":"lab","tool":"honestangle","tool_version":"2.2.0","width":128}')

    def test_receipt_seal_matches_browser_vector(self):
        self.assertEqual(sealed_receipt(dict(KAT_BODY))["receipt_sha256"],
                         "3491b199c90f87ee246f455eb8eda1568985ab2a21fbf1b8ed3270bd67eef53b")


class TestAdversarialProofs(unittest.TestCase):
    """Forgery and malformed-proof rejection paths the lab scenario 5 mirrors."""

    def test_wrong_sibling_rejected(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2)
        proof[0] = "ff" * 32
        self.assertFalse(verify_proof_at(leaves[0], proof, root, 0, 8, ALG_V2))

    def test_wrong_leaf_rejected(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        self.assertFalse(verify_proof_at(leaves[1], merkle_proof(leaves, 0, ALG_V2),
                                         root, 0, 8, ALG_V2))

    def test_wrong_position_rejected(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        self.assertFalse(verify_proof_at(leaves[2], merkle_proof(leaves, 2, ALG_V2),
                                         root, 3, 8, ALG_V2))

    def test_proof_cannot_replay_under_other_counts(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2)
        leaked = False
        for bogus in (4, 16, 64):
            try:
                if verify_proof_at(leaves[0], proof, root, 0, bogus, ALG_V2):
                    leaked = True
            except (ValueError, TypeError):
                pass
        self.assertFalse(leaked, "proof accepted under a detached count")

    def test_phantom_index_rejected(self):
        leaves = make_leaves(7)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 6, ALG_V2)
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[6], proof, root, 7, 7, ALG_V2)

    def test_truncated_proof_refused(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        with self.assertRaisesRegex(ValueError, "too short"):
            verify_proof_at(leaves[0], merkle_proof(leaves, 0, ALG_V2)[:-1],
                            root, 0, 8, ALG_V2)

    def test_overlong_proof_refused(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2) + ["ab" * 32]
        with self.assertRaisesRegex(ValueError, "entries"):
            verify_proof_at(leaves[0], proof, root, 0, 8, ALG_V2)

    def test_internal_node_replay_fails_as_leaf(self):
        """A level-1 node digest cannot be spliced in as a leaf under v2."""
        leaves = make_leaves(4)
        level0 = [H(LEAF_PREFIX + bytes.fromhex(d)).digest() for d in leaves]
        inner_left = H(NODE_PREFIX + level0[0] + level0[1]).hexdigest()
        forged = [inner_left] + leaves[2:]
        self.assertNotEqual(merkle_root(forged, ALG_V2), merkle_root(leaves, ALG_V2))
        # A bare node digest offered as a leaf is refused: the verifier either
        # rejects the digest outright or the wrapped root cannot match.
        try:
            ok = verify_proof_at(inner_left, [], merkle_root(leaves, ALG_V2),
                                 0, 4, ALG_V2)
        except (ValueError, TypeError):
            ok = False
        self.assertFalse(ok)

    def test_malformed_hex_sibling_raises(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2)
        proof[0] = "zz" * 32
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], proof, root, 0, 4, ALG_V2)

    def test_wrong_length_sibling_raises(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2)
        proof[0] = "ab" * 16
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], proof, root, 0, 4, ALG_V2)

    def test_bool_and_negative_index_raise(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves, ALG_V2)
        proof = merkle_proof(leaves, 0, ALG_V2)
        for bad in (True, -1, 1.5, "0"):
            with self.subTest(bad=bad):
                with self.assertRaises((ValueError, TypeError)):
                    verify_proof_at(leaves[0], proof, root, bad, 4, ALG_V2)

    def test_missing_leaf_count_under_v2_raises(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves, ALG_V2)
        with self.assertRaisesRegex(ValueError, "leaf_count"):
            verify_proof_at(leaves[0], [], root, 0, None, ALG_V2)

    def test_invalid_leaf_count_types_raise(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves, ALG_V2)
        for bad in (0, -3, True, 2.5, "4"):
            with self.subTest(bad=bad):
                with self.assertRaises((ValueError, TypeError)):
                    verify_proof_at(leaves[0], [], root, 0, bad, ALG_V2)

    def test_proof_on_empty_tree_raises(self):
        with self.assertRaises(ValueError):
            merkle_root([], ALG_V2)

    def test_proof_index_out_of_range_raises(self):
        with self.assertRaises(IndexError):
            merkle_proof(make_leaves(4), 4, ALG_V2)

    def test_audit_proof_out_of_range_raises(self):
        with self.assertRaises(IndexError):
            audit_proof(make_leaves(4), 9, algorithm=ALG_V2)

    def test_unknown_algorithm_rejected_everywhere(self):
        leaves = make_leaves(4)
        with self.assertRaises(ValueError):
            merkle_root(leaves, "sha256-evil")
        with self.assertRaises(ValueError):
            merkle_proof(leaves, 0, "sha256-evil")
        with self.assertRaises(ValueError):
            audit_proof(leaves, 0, algorithm="sha256-evil")
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], [], "ab" * 32, 0, 4, "sha256-evil")

    def test_v1_proofs_still_verify_for_legacy_receipts(self):
        leaves = make_leaves(6)
        root = merkle_root(leaves, ALG_V1)
        for i in range(6):
            self.assertTrue(verify_proof_at(leaves[i], merkle_proof(leaves, i, ALG_V1),
                                            root, i, 6, ALG_V1))

    def test_v1_and_v2_roots_differ(self):
        leaves = make_leaves(8)
        self.assertNotEqual(merkle_root(leaves, ALG_V1), merkle_root(leaves, ALG_V2))


class TestReceiptHardening(unittest.TestCase):
    """Malformed and tampered receipt handling, the lab scenario 6 mirror."""

    def setUp(self):
        self.t = TempImg()
        self.receipt = create_receipt(self.t.orig, self.t.block)

    def test_fresh_receipt_is_intact_and_valid(self):
        self.assertTrue(receipt_intact(self.receipt))
        self.assertEqual(validate_receipt(self.receipt), [])
        self.assertEqual(receipt_validation_errors(self.receipt), [])

    def test_each_required_field_missing_is_named(self):
        for key in ("tool", "tool_version", "algorithm", "image_sha256", "width",
                    "height", "channels", "block_size", "block_count",
                    "merkle_root", "leaf_digests", "note", "created_utc",
                    "receipt_sha256"):
            r = dict(self.receipt)
            del r[key]
            errors = validate_receipt(r)
            self.assertTrue(any("missing field: %s" % key in e for e in errors),
                            "missing %s not named" % key)

    def test_malformed_hex_fields_named(self):
        for key in ("image_sha256", "merkle_root", "receipt_sha256"):
            r = dict(self.receipt)
            r[key] = "zz"
            self.assertTrue(any(key in e for e in validate_receipt(r)))

    def test_non_integer_geometry_named(self):
        for key, bad in (("width", "x"), ("height", 12.5), ("channels", True),
                         ("block_size", 0), ("block_count", -4)):
            r = dict(self.receipt)
            r[key] = bad
            self.assertTrue(any(key in e for e in validate_receipt(r)),
                            "%s=%r accepted" % (key, bad))

    def test_invalid_channel_count_named(self):
        r = dict(self.receipt)
        r["channels"] = 2
        self.assertTrue(any("channels" in e for e in validate_receipt(r)))

    def test_block_count_grid_disagreement_named(self):
        r = dict(self.receipt)
        r["block_count"] = r["block_count"] + 1
        r["leaf_digests"] = r["leaf_digests"] + [hexs(200)]
        errors = validate_receipt(r)
        self.assertTrue(any("grid" in e or "block_count" in e for e in errors))

    def test_grid_rows_disagreement_named(self):
        r = dict(self.receipt)
        r["grid_rows"] = r.get("grid_rows", 4) + 5
        self.assertTrue(any("grid_rows" in e for e in validate_receipt(r)))

    def test_empty_and_malformed_leaf_lists_named(self):
        for bad in ([], "abc", [hexs(1), "zz"], [hexs(1), 7]):
            r = dict(self.receipt)
            r["leaf_digests"] = bad
            self.assertTrue(validate_receipt(r), "%r accepted" % (bad,))

    def test_unknown_algorithm_and_tool_named(self):
        r = dict(self.receipt)
        r["algorithm"] = "md5-merkle"
        r["tool"] = "forger"
        errors = validate_receipt(r)
        self.assertTrue(any("algorithm" in e for e in errors))
        self.assertTrue(any("tool" in e for e in errors))

    def test_non_dict_receipt_named(self):
        self.assertEqual(validate_receipt([1, 2]), ["receipt is not a JSON object"])
        self.assertEqual(validate_receipt("x"), ["receipt is not a JSON object"])

    def test_leaf_swap_names_the_tampered_field(self):
        r = dict(self.receipt)
        r["leaf_digests"] = list(r["leaf_digests"])
        r["leaf_digests"][0] = "ab" * 32
        joined = "; ".join(receipt_validation_errors(r))
        self.assertIn("leaf_digests were altered", joined)

    def test_field_swap_names_canonical_mismatch(self):
        r = dict(self.receipt)
        r["created_utc"] = "1999-12-31T23:59:59Z"
        joined = "; ".join(receipt_validation_errors(r))
        self.assertIn("canonical body", joined)

    def test_missing_seal_named(self):
        r = dict(self.receipt)
        del r["receipt_sha256"]
        self.assertEqual(receipt_validation_errors(r), ["receipt_sha256 is missing"])
        self.assertFalse(receipt_intact(r))

    def test_resealed_forgery_fails_at_merkle_root(self):
        """Recomputing every checksum after a leaf swap still misses the root."""
        r = json.loads(json.dumps(self.receipt))
        r["leaf_digests"][3] = "aa" * 32
        r["leaf_digest_sha256"] = sha256_hex("".join(r["leaf_digests"]).encode("ascii"))
        sealed_receipt(r)
        self.assertTrue(receipt_intact(r))
        self.assertTrue(any("merkle_root" in e for e in receipt_validation_errors(r)))
        result = verify_image(self.t.orig, r)
        self.assertEqual(result["verdict"], "RECEIPT_INVALID")
        self.assertIn("Merkle root", result["reason"])

    def test_round_trip_write_and_load(self):
        path = os.path.join(self.t.dir, "r.json")
        write_receipt(self.receipt, path)
        loaded = load_receipt(path)
        self.assertEqual(loaded["merkle_root"], self.receipt["merkle_root"])
        self.assertTrue(receipt_intact(loaded))

    def test_load_receipt_rejects_non_object_json(self):
        path = os.path.join(self.t.dir, "bad.json")
        with open(path, "w") as f:
            f.write("[1,2,3]")
        with self.assertRaises(ValueError):
            load_receipt(path)

    def test_load_receipt_rejects_truncated_json(self):
        path = os.path.join(self.t.dir, "trunc.json")
        with open(path, "w") as f:
            f.write('{"tool": "honestangle", "wi')
        with self.assertRaises(ValueError):
            load_receipt(path)

    def test_load_receipt_rejects_oversized(self):
        path = os.path.join(self.t.dir, "big.json")
        with open(path, "w") as f:
            f.write(" " * (64 * 1024 + 1))
        # 64 KiB is far below the cap; grow the file to exceed it cheaply.
        with open(path, "ab") as f:
            f.truncate(64 * 1024 * 1024 + 8)
        with self.assertRaisesRegex(ValueError, "limit"):
            load_receipt(path)


class TestVerifyEndToEnd(unittest.TestCase):
    """The six browser lab scenarios exercised through the real CLI path."""

    def setUp(self):
        self.t = TempImg()
        self.receipt = create_receipt(self.t.orig, self.t.block)

    def test_authentic_verifies(self):
        result = verify_image(self.t.orig, self.receipt)
        self.assertEqual(result["verdict"], "VERIFIED")
        self.assertEqual(result["blocks_total"], 24)
        self.assertEqual(result["blocks_changed"], 0)
        self.assertTrue(result["localized"])
        self.assertEqual(validate_result_shape(result), [])

    def test_splice_localizes_exact_tiles(self):
        edited = self.t.edited(x0=16, y0=16, w=48, h=32)
        result = verify_image(edited, self.receipt)
        self.assertEqual(result["verdict"], "TAMPERED")
        changed = {(b["row"], b["col"]) for b in result["blocks"] if not b["matched"]}
        self.assertEqual(changed, {(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3)})
        self.assertEqual(result["blocks_changed"], 6)
        self.assertAlmostEqual(result["tamper_ratio"], 0.25, places=4)

    def test_splice_rects_and_merges(self):
        edited = self.t.edited(x0=16, y0=16, w=48, h=32)
        result = verify_image(edited, self.receipt)
        rects = changed_rects(result)
        self.assertEqual(len(rects), 6)
        merged = merged_rects(result)
        self.assertEqual(merged, [(16, 16, 48, 16), (16, 32, 48, 16)])

    def test_global_drift_regenerated(self):
        result = verify_image(self.t.drifted(), self.receipt)
        self.assertEqual(result["verdict"], "REGENERATED")
        self.assertEqual(result["blocks_changed"], result["blocks_total"])

    def test_crop_flags_dimensions(self):
        result = verify_image(self.t.cropped(64, 48), self.receipt)
        self.assertEqual(result["verdict"], "DIMENSIONS_MISMATCH")
        self.assertFalse(result["localized"])
        self.assertIn("64x48", result["reason"])

    def test_missing_image_unreadable(self):
        result = verify_image(os.path.join(self.t.dir, "nope.png"), self.receipt)
        self.assertEqual(result["verdict"], "IMAGE_UNREADABLE")

    def test_non_png_image_unreadable(self):
        path = os.path.join(self.t.dir, "x.png")
        with open(path, "wb") as f:
            f.write(b"this is not a png")
        result = verify_image(path, self.receipt)
        self.assertEqual(result["verdict"], "IMAGE_UNREADABLE")

    def test_directory_as_image_unreadable(self):
        result = verify_image(self.t.dir, self.receipt)
        self.assertEqual(result["verdict"], "IMAGE_UNREADABLE")

    def test_malformed_receipt_invalid(self):
        r = dict(self.receipt)
        del r["merkle_root"]
        result = verify_image(self.t.orig, r)
        self.assertEqual(result["verdict"], "RECEIPT_INVALID")
        self.assertIn("malformed receipt", result["reason"])

    def test_tampered_receipt_refused(self):
        r = dict(self.receipt)
        r["note"] = "forged note"
        result = verify_image(self.t.orig, r)
        self.assertEqual(result["verdict"], "RECEIPT_INVALID")
        self.assertIn("self-integrity", result["reason"])

    def test_leaf_swap_forgery_refused_even_resealed(self):
        r = json.loads(json.dumps(self.receipt))
        r["leaf_digests"][0] = "cd" * 32
        r["leaf_digest_sha256"] = sha256_hex("".join(r["leaf_digests"]).encode("ascii"))
        sealed_receipt(r)
        result = verify_image(self.t.orig, r)
        self.assertEqual(result["verdict"], "RECEIPT_INVALID")

    def test_result_csv_is_deterministic_and_formula_safe(self):
        edited = self.t.edited(x0=16, y0=16, w=32, h=16)
        result = verify_image(edited, self.receipt)
        csv1 = result_csv(result)
        self.assertEqual(csv1, result_csv(result))
        self.assertTrue(csv1.startswith("row,col,x,y,w,h,matched\n"))
        lines = csv1.strip().split("\n")
        self.assertEqual(len(lines), result["blocks_total"] + 1)
        for line in lines[1:]:
            for cell in line.split(","):
                self.assertFalse(cell[:1] in ("=", "+", "-", "@"), cell)

    def test_csv_cell_neutralizes_formula_prefixes(self):
        for danger in ("=cmd", "+1+1", "-5", "@x", " lead", "\ttab"):
            self.assertTrue(_csv_cell(danger).startswith("'"), danger)

    def test_csv_cell_quotes_separators(self):
        self.assertEqual(_csv_cell('a,b'), '"a,b"')
        self.assertEqual(_csv_cell('say "hi"'), '"say ""hi"""')
        self.assertEqual(_csv_cell("two\nlines"), '"two\nlines"')

    def test_result_json_round_trip(self):
        result = verify_image(self.t.edited(), self.receipt)
        path = os.path.join(self.t.dir, "res.json")
        result_json(result, path)
        with open(path) as f:
            loaded = json.load(f)
        self.assertEqual(loaded["verdict"], result["verdict"])
        self.assertEqual(loaded["blocks"], result["blocks"])

    def test_report_analysis_attached(self):
        result = verify_image(self.t.edited(), self.receipt, report=True)
        self.assertIn("analysis", result)
        self.assertTrue(result["analysis"]["regions"])

    def test_verdict_is_stable_across_runs(self):
        a = verify_image(self.t.edited(), self.receipt)
        b = verify_image(self.t.edited(), self.receipt)
        self.assertEqual(a, b)


class TestJsPythonCrossCheck(unittest.TestCase):
    """The browser workbench recomputes identical digests in pure JavaScript."""

    def _node(self, expr):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = (
            "const D=require('./tests/demo_dom_harness.js');"
            "const v=D.createContext().window.HonestAngleViewer;"
            "console.log(%s);" % expr)
        out = subprocess.run([node, "-e", script], cwd=REPO, capture_output=True,
                             text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr[-500:])
        return out.stdout.strip()

    def test_js_merkle_root_matches_python(self):
        js_root = self._node(
            "v.merkleRoot([1,2,3,4,5].map(i=>('0'+i.toString(16)).slice(-2).repeat(32)))")
        self.assertEqual(js_root, merkle_root(make_leaves(5), ALG_V2))
        self.assertEqual(js_root, V2_ROOTS[5])

    def test_js_sha256_matches_python(self):
        js_sha = self._node("v.sha256hex('HonestAngle')")
        self.assertEqual(js_sha, hashlib.sha256(b"HonestAngle").hexdigest())

    def test_js_receipt_seal_matches_python(self):
        body_json = json.dumps(KAT_BODY)
        expr = ("(function(){var b=%s;v.sealReceiptBody(b);"
                "return b.receipt_sha256})()" % body_json)
        self.assertEqual(self._node(expr), sealed_receipt(dict(KAT_BODY))["receipt_sha256"])

    def test_js_proof_matches_python(self):
        expr = ("v.merkleProof([1,2,3,4,5,6,7,8].map("
                "i=>('0'+i.toString(16)).slice(-2).repeat(32)),3).join('|')")
        self.assertEqual(self._node(expr), "|".join(merkle_proof(make_leaves(8), 3, ALG_V2)))

    def test_js_verify_proof_matches_python(self):
        expr = ("(function(){var L=[1,2,3,4,5,6,7].map("
                "i=>('0'+i.toString(16)).slice(-2).repeat(32));"
                "var r=v.merkleRoot(L);"
                "return v.verifyProofAt(L[4],v.merkleProof(L,4),r,4,7)})()")
        self.assertEqual(self._node(expr), "true")


class TestBlockGridEdges(unittest.TestCase):
    """Grid geometry edge cases that the tile inspector relies on."""

    def test_block_grid_covers_every_pixel_once(self):
        grid = list(block_grid(37, 29, 16))
        self.assertEqual(len(grid), 6)
        covered = set()
        for _, _, x, y, w, h in grid:
            for dy in range(h):
                for dx in range(w):
                    p = (y + dy) * 37 + x + dx
                    self.assertNotIn(p, covered)
                    covered.add(p)
        self.assertEqual(len(covered), 37 * 29)

    def test_edge_blocks_take_partial_size(self):
        grid = list(block_grid(37, 29, 16))
        last = grid[-1]
        self.assertEqual((last[4], last[5]), (5, 13))

    def test_single_pixel_image_single_block(self):
        grid = list(block_grid(1, 1, 16))
        self.assertEqual(len(grid), 1)
        self.assertEqual(grid[0][2:], (0, 0, 1, 1))

    def test_block_size_zero_rejected(self):
        with self.assertRaises(ValueError):
            list(block_grid(10, 10, 0))

    def test_image_blocks_rows_cols_scan_order(self):
        t = TempImg(w=48, h=32, ch=3, block=16)
        meta, leaves = image_blocks(t.orig, 16)
        self.assertEqual(meta["width"], 48)
        self.assertEqual(len(leaves), 6)
        self.assertEqual([(l["row"], l["col"]) for l in leaves],
                         [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2)])
        for leaf in leaves:
            self.assertRegex(leaf["digest"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
