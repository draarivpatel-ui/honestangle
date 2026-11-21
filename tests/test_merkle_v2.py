"""Hardened Merkle tree tests: domain separation, promotion, forgery resistance.

v2 hashes leaf nodes as SHA256(0x00 || digest) and internal nodes as
SHA256(0x01 || left || right), and promotes an odd tail node instead of
duplicating it. These tests pin the construction and demonstrate that the
forgery paths open under v1 are closed under v2.
"""
import hashlib
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from honestangle.hashing import (ALG_V1, ALG_V2, ALGORITHMS, DEFAULT_ALGORITHM,
                                 LEAF_PREFIX, NODE_PREFIX, ROOT_PREFIX,
                                 audit_proof, image_blocks, merkle_proof,
                                 merkle_root, sha256_hex, verify_proof_at)
from honestangle.receipt import create_receipt, receipt_intact
from honestangle.scene import write_scene
from honestangle.verify import validate_receipt, verify_image

H = hashlib.sha256


def leaf_node(digest_hex):
    return H(LEAF_PREFIX + bytes.fromhex(digest_hex)).digest()


def node(left, right):
    return H(NODE_PREFIX + left + right).digest()


def wrap(inner_digest, count):
    """The v2 count-bound root wrap, mirrored for expected-value tests."""
    return H(ROOT_PREFIX + inner_digest + struct.pack(">Q", count)).hexdigest()


def hexs(i):
    return ("%02x" % i) * 32


class TempImg:
    def __init__(self, w=64, h=48, ch=3):
        self.dir = tempfile.mkdtemp()
        self.orig = os.path.join(self.dir, "orig.png")
        write_scene(self.orig, w, h, ch)
        self.w, self.h, self.ch = w, h, ch


def make_leaves(n):
    return [hexs(i + 1) for i in range(n)]


class TestDomainSeparation(unittest.TestCase):
    def test_v2_is_the_default(self):
        self.assertEqual(DEFAULT_ALGORITHM, ALG_V2)
        self.assertIn(ALG_V1, ALGORITHMS)
        self.assertIn(ALG_V2, ALGORITHMS)

    def test_single_leaf_root_is_wrapped(self):
        d = hexs(7)
        self.assertEqual(merkle_root([d]), wrap(leaf_node(d), 1))
        self.assertNotEqual(merkle_root([d]), leaf_node(d).hex())
        self.assertNotEqual(merkle_root([d]), d)  # v1 returned the bare digest

    def test_two_leaf_root_uses_node_prefix(self):
        a, b = hexs(1), hexs(2)
        expect = wrap(node(leaf_node(a), leaf_node(b)), 2)
        self.assertEqual(merkle_root([a, b]), expect)

    def test_v1_and_v2_roots_differ(self):
        leaves = make_leaves(8)
        self.assertNotEqual(merkle_root(leaves, ALG_V1), merkle_root(leaves, ALG_V2))

    def test_leaf_prefix_never_equals_node_prefix(self):
        self.assertNotEqual(LEAF_PREFIX, NODE_PREFIX)

    def test_block_digest_namespace_disjoint_from_node_namespace(self):
        """No leaf preimage can also be an internal node preimage."""
        a, b = hexs(1), hexs(2)
        inner = node(leaf_node(a), leaf_node(b))
        # The internal node's preimage is 65 bytes (0x01 || 32 || 32); a leaf
        # preimage is 33 bytes (0x00 || 32). Lengths alone disjoint them.
        self.assertEqual(len(NODE_PREFIX) + 64, 65)
        self.assertEqual(len(LEAF_PREFIX) + 32, 33)
        self.assertNotEqual(inner, leaf_node(a))


class TestPromotion(unittest.TestCase):
    def test_three_leaves_promotes_last(self):
        leaves = make_leaves(3)
        top = node(node(leaf_node(leaves[0]), leaf_node(leaves[1])),
                   leaf_node(leaves[2]))
        self.assertEqual(merkle_root(leaves), wrap(top, 3))

    def test_five_leaves_two_promotions(self):
        leaves = make_leaves(5)
        l = [leaf_node(d) for d in leaves]
        lvl1 = [node(l[0], l[1]), node(l[2], l[3]), l[4]]
        lvl2 = [node(lvl1[0], lvl1[1]), lvl1[2]]
        root = node(lvl2[0], lvl2[1])
        self.assertEqual(merkle_root(leaves), wrap(root, 5))

    def test_odd_leaf_proof_has_no_phantom_sibling(self):
        leaves = make_leaves(5)
        proof = merkle_proof(leaves, 4)
        # Leaf 4 promotes twice (levels 0 and 1) and pairs once at the top.
        self.assertEqual(len(proof), 1)
        top_sibling = node(leaf_node(leaves[0]), leaf_node(leaves[1]))
        self.assertNotEqual(proof[0], leaf_node(leaves[4]).hex())
        self.assertTrue(verify_proof_at(leaves[4], proof, merkle_root(leaves), 4, 5))

    def test_v1_duplicates_last_node(self):
        """v1 proof for the odd tail carries its own digest as sibling."""
        leaves = make_leaves(3)
        proof = merkle_proof(leaves, 2, ALG_V1)
        self.assertEqual(proof[0], leaves[2])

    def test_v1_four_leaf_ambiguity_is_real(self):
        """Under v1, [a,b,c] and [a,b,c,c] commit the same root."""
        a, b, c = hexs(1), hexs(2), hexs(3)
        self.assertEqual(merkle_root([a, b, c], ALG_V1),
                         merkle_root([a, b, c, c], ALG_V1))
        self.assertNotEqual(merkle_root([a, b, c], ALG_V2),
                            merkle_root([a, b, c, c], ALG_V2))


class TestV2Proofs(unittest.TestCase):
    def test_every_index_verifies_on_odd_grid(self):
        for n in (1, 2, 3, 5, 7, 9, 13):
            leaves = make_leaves(n)
            root = merkle_root(leaves)
            for i in range(n):
                proof = merkle_proof(leaves, i)
                self.assertTrue(verify_proof_at(leaves[i], proof, root, i, n),
                                "n=%d i=%d" % (n, i))

    def test_every_index_verifies_on_real_image_grid(self):
        t = TempImg(70, 50)
        _, leaves = image_blocks(t.orig, 16)  # 4 x 5 grid, 20 leaves
        root = merkle_root(leaves)
        for i in range(len(leaves)):
            proof = merkle_proof(leaves, i)
            self.assertTrue(verify_proof_at(leaves[i]["digest"], proof, root, i,
                                            len(leaves)), "leaf %d" % i)

    def test_count_is_required(self):
        leaves = make_leaves(4)
        proof = merkle_proof(leaves, 0)
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], proof, merkle_root(leaves), 0)

    def test_index_outside_count_rejected(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 3)
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[3], proof, root, 3, 3)

    def test_bad_count_values_rejected(self):
        leaves = make_leaves(4)
        for bad in (0, -1, 2.5, True, "4"):
            with self.assertRaises(ValueError):
                verify_proof_at(leaves[0], [], "00" * 32, 0, bad)

    def test_too_short_proof_rejected(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 0)
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], proof[:-1], root, 0, 8)

    def test_too_long_proof_rejected(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 0) + ["ab" * 32]
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[0], proof, root, 0, 8)

    def test_wrong_sibling_fails(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 0)
        proof[0] = "ff" * 32
        self.assertFalse(verify_proof_at(leaves[0], proof, root, 0, 8))

    def test_wrong_leaf_fails(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 0)
        self.assertFalse(verify_proof_at(leaves[1], proof, root, 0, 8))

    def test_wrong_position_fails(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        proof = merkle_proof(leaves, 2)
        self.assertFalse(verify_proof_at(leaves[2], proof, root, 3, 8))

    def test_v2_proof_replay_under_v1_fails(self):
        """A v2 proof is not valid against the same leaf list under v1."""
        leaves = make_leaves(6)
        proof = merkle_proof(leaves, 0)
        self.assertFalse(verify_proof_at(leaves[0], proof,
                                         merkle_root(leaves, ALG_V1), 0,
                                         algorithm=ALG_V1))


class TestForgeryResistance(unittest.TestCase):
    def test_subtree_splice_as_leaf_blocked(self):
        """v1 accepted an internal node digest as a leaf; v2 does not."""
        a, b = hexs(1), hexs(2)
        forged_leaf = H(bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()
        # Under v1 the forged 'leaf' IS the root of a 1-leaf tree.
        self.assertTrue(verify_proof_at(forged_leaf, [], forged_leaf, 0,
                                        algorithm=ALG_V1))
        # Under v2 the same presentation is not a valid single-leaf root.
        self.assertFalse(verify_proof_at(forged_leaf, [], forged_leaf, 0, 1))

    def test_phantom_index_rejected(self):
        """v1's duplicated tail let a leaf verify at a phantom index too."""
        leaves = make_leaves(3)
        root_v1 = merkle_root(leaves, ALG_V1)
        proof = merkle_proof(leaves, 2, ALG_V1)
        # The same proof replays at phantom index 3 under v1 (the duplicate).
        self.assertTrue(verify_proof_at(leaves[2], proof, root_v1, 3,
                                        algorithm=ALG_V1))
        # Under v2 the phantom index is out of range for the committed count.
        with self.assertRaises(ValueError):
            verify_proof_at(leaves[2], merkle_proof(leaves, 2),
                            merkle_root(leaves), 3, 3)

    def test_cannot_extend_leaf_list(self):
        leaves = make_leaves(4)
        root = merkle_root(leaves)
        extended = leaves + [hexs(9)]
        self.assertNotEqual(merkle_root(extended), root)

    def test_proof_cannot_replay_under_other_counts(self):
        """The count-bound root rejects every alternate (index, count) claim."""
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        for i in range(8):
            proof = merkle_proof(leaves, i)
            for count in (1, 2, 3, 5, 7, 9, 16):
                if count == 8:
                    continue
                for idx in range(min(count, i + 1)):
                    try:
                        ok = verify_proof_at(leaves[i], proof, root, idx, count)
                    except ValueError:
                        ok = False
                    self.assertFalse(ok, "leaf %d replayed at idx %d of %d"
                                   % (i, idx, count))

    def test_proof_cannot_replay_under_other_indices(self):
        leaves = make_leaves(8)
        root = merkle_root(leaves)
        for i in range(8):
            proof = merkle_proof(leaves, i)
            for idx in range(8):
                if idx != i:
                    self.assertFalse(verify_proof_at(leaves[i], proof, root, idx, 8))

    def test_audit_trail_self_consistent(self):
        leaves = make_leaves(7)
        for i in range(7):
            trail = audit_proof(leaves, i)
            self.assertTrue(trail["valid"])
            self.assertEqual(trail["leaf_count"], 7)
            self.assertEqual(trail["algorithm"], ALG_V2)
            self.assertEqual(trail["computed_root"], trail["expected_root"])

    def test_audit_trail_marks_promoted_levels(self):
        leaves = make_leaves(5)
        trail = audit_proof(leaves, 4)
        promoted = [s for s in trail["steps"] if s["sibling_side"] == "promoted"]
        self.assertEqual(len(promoted), 2)
        for step in promoted:
            self.assertIsNone(step["sibling"])
            self.assertEqual(step["before"], step["after"])

    def test_audit_rejects_bad_index(self):
        with self.assertRaises(IndexError):
            audit_proof(make_leaves(4), 9)


class TestReceiptV2(unittest.TestCase):
    def test_new_receipts_use_v2(self):
        t = TempImg(48, 32)
        r = create_receipt(t.orig, block_size=16)
        self.assertEqual(r["algorithm"], ALG_V2)
        self.assertEqual(r["tool_version"], "2.2.0")
        self.assertEqual(validate_receipt(r), [])

    def test_v2_receipt_verifies_end_to_end(self):
        t = TempImg(48, 32)
        r = create_receipt(t.orig, block_size=16)
        self.assertEqual(verify_image(t.orig, r)["verdict"], "VERIFIED")

    def test_legacy_v1_receipt_still_verifies(self):
        """Receipts written before v2 keep verifying under their own algorithm."""
        t = TempImg(48, 32)
        r = create_receipt(t.orig, block_size=16)
        r["algorithm"] = ALG_V1
        r["merkle_root"] = merkle_root(r["leaf_digests"], ALG_V1)
        from honestangle.receipt import canonical_json, sha256_hex as sh
        rest = {k: v for k, v in r.items() if k != "receipt_sha256"}
        r["receipt_sha256"] = sh(canonical_json(rest).encode("utf-8"))
        self.assertTrue(receipt_intact(r))
        self.assertEqual(validate_receipt(r), [])
        self.assertEqual(verify_image(t.orig, r)["verdict"], "VERIFIED")

    def test_algorithm_confusion_refused(self):
        """A receipt re-signed under the wrong algorithm is rejected."""
        t = TempImg(48, 32)
        r = create_receipt(t.orig, block_size=16)  # v2 receipt
        r["algorithm"] = ALG_V1  # attacker downgrades the named algorithm
        from honestangle.receipt import canonical_json, sha256_hex as sh
        rest = {k: v for k, v in r.items() if k != "receipt_sha256"}
        r["receipt_sha256"] = sh(canonical_json(rest).encode("utf-8"))
        res = verify_image(t.orig, r)
        self.assertEqual(res["verdict"], "RECEIPT_INVALID")
        self.assertIn("Merkle root", res["reason"])

    def test_archived_gpu_receipt_stays_consistent(self):
        """The v1 GPU run receipt archived in this repo still checks out."""
        import json
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "receipts", "gpu_run_receipt.json")
        if not os.path.exists(path):
            self.skipTest("archived receipt not present")
        with open(path, "r", encoding="utf-8") as f:
            r = json.load(f)
        self.assertEqual(r["algorithm"], ALG_V1)
        self.assertEqual(validate_receipt(r), [])
        self.assertTrue(receipt_intact(r))
        self.assertEqual(merkle_root(r["leaf_digests"], ALG_V1), r["merkle_root"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
