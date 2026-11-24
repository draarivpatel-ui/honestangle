"""Block grid hashing and Merkle tree construction for pixel provenance.

Two tree algorithms are supported. ``sha256-block-merkle`` (v1) is the original
construction: plain ``SHA256(left || right)`` for internal nodes and the last
node duplicated when a level has an odd count. It is kept so receipts written
by tool versions 2.0.x and 2.1.0 still verify.

``sha256-block-merkle-v2`` hardens the tree with domain separation, odd node
promotion and a count-bound root:

* Leaf nodes are ``SHA256(0x00 || block_digest)`` and internal nodes are
  ``SHA256(0x01 || left || right)``. A block digest can never collide with an
  internal node preimage, which removes the second-preimage and subtree-splice
  forgery paths that plain concatenation allows.
* When a level has an odd node count the last node is promoted to the next
  level instead of being duplicated. Duplication let a leaf be proven at two
  different positions (the real index and the phantom copy) and let different
  leaf lists share one root; promotion makes every proof position unique.
* The committed root wraps the tree's inner root with the leaf count,
  ``SHA256(0x02 || inner_root || count)``. An audit proof that replays under a
  different ``(index, count)`` claim is then rejected by the root itself, so
  position claims cannot be detached from the committed tree size.
"""
import hashlib
import struct

from .pngio import read_png

ALG_V1 = "sha256-block-merkle"
ALG_V2 = "sha256-block-merkle-v2"
ALGORITHMS = (ALG_V1, ALG_V2)
DEFAULT_ALGORITHM = ALG_V2
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
ROOT_PREFIX = b"\x02"


def _check_alg(algorithm):
    if algorithm not in ALGORITHMS:
        raise ValueError("unsupported algorithm: %r" % algorithm)
    return algorithm


def _leaf_node(digest_bytes, algorithm):
    """Map a stored block digest to its level-zero tree node."""
    if algorithm == ALG_V2:
        return hashlib.sha256(LEAF_PREFIX + digest_bytes).digest()
    return digest_bytes


def _join(left, right, algorithm):
    """Hash an internal node from two child nodes."""
    if algorithm == ALG_V2:
        return hashlib.sha256(NODE_PREFIX + left + right).digest()
    return hashlib.sha256(left + right).digest()


def _wrap_root(inner, leaf_count, algorithm):
    """Bind the tree's inner root to its leaf count (v2 only).

    Without the wrap, one audit proof can verify under several ``(index,
    count)`` claims because the walk only consumes count structurally. Folding
    the count into the committed root means a verifier needs no trusted side
    channel for the tree size: the claim is checked by the hash itself.
    """
    if algorithm == ALG_V2:
        return hashlib.sha256(ROOT_PREFIX + inner + struct.pack(">Q", leaf_count)).digest()
    return inner


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def block_grid(width, height, block_size):
    """Yield (row, col, x, y, w, h) for every block in scan order."""
    vals = (width, height, block_size)
    if any(not isinstance(v, int) or isinstance(v, bool) or v <= 0 for v in vals):
        raise ValueError("width, height and block_size must be positive integers")
    rows = (height + block_size - 1) // block_size
    cols = (width + block_size - 1) // block_size
    for r in range(rows):
        for c in range(cols):
            x = c * block_size
            y = r * block_size
            w = min(block_size, width - x)
            h = min(block_size, height - y)
            yield r, c, x, y, w, h


def block_bytes(pixels, width, channels, x, y, w, h):
    """Concatenate the raw bytes of one rectangular block, row by row."""
    stride = width * channels
    out = bytearray()
    mv = memoryview(pixels)
    for dy in range(h):
        start = (y + dy) * stride + x * channels
        out.extend(mv[start:start + w * channels])
    return bytes(out)


def image_blocks(path, block_size):
    """Read a PNG and return (meta, leaves) where leaves are per-block digests."""
    width, height, channels, pixels = read_png(path)
    meta = {
        "width": width,
        "height": height,
        "channels": channels,
        "block_size": block_size,
    }
    leaves = []
    for r, c, x, y, w, h in block_grid(width, height, block_size):
        digest = sha256_hex(block_bytes(pixels, width, channels, x, y, w, h))
        leaves.append({"row": r, "col": c, "x": x, "y": y, "w": w, "h": h, "digest": digest})
    return meta, leaves


def _leaf_level(leaves, algorithm):
    return [_leaf_node(_digest_bytes(item), algorithm) for item in leaves]


def _next_level(level, algorithm):
    nxt = []
    for i in range(0, len(level), 2):
        if i + 1 < len(level):
            nxt.append(_join(level[i], level[i + 1], algorithm))
        elif algorithm == ALG_V2:
            nxt.append(level[i])  # promote the unpaired node, do not duplicate it
        else:
            nxt.append(_join(level[i], level[i], algorithm))
    return nxt


def merkle_root(leaves, algorithm=DEFAULT_ALGORITHM):
    """Merkle root over leaf digests.

    v1 duplicates the odd last node at each level; v2 promotes it and wraps
    the inner root with the leaf count, so the returned digest commits both
    the tree shape and its size.
    """
    _check_alg(algorithm)
    if not leaves:
        raise ValueError("no leaves")
    level = _leaf_level(leaves, algorithm)
    while len(level) > 1:
        level = _next_level(level, algorithm)
    return _wrap_root(level[0], len(leaves), algorithm).hex()


def merkle_proof(leaves, index, algorithm=DEFAULT_ALGORITHM):
    """Return the audit proof (list of hex neighbor digests) for leaf index.

    Under v2 a promoted node contributes no sibling at that level, so proof
    lengths vary by index; the count-aware verifier reconstructs the levels.
    """
    _check_alg(algorithm)
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    level = _leaf_level(leaves, algorithm)
    proof = []
    idx = index
    while len(level) > 1:
        if algorithm == ALG_V1 and len(level) % 2:
            level.append(level[-1])
        if algorithm == ALG_V2 and idx == len(level) - 1 and len(level) % 2:
            pass  # unpaired node promotes; no sibling exists at this level
        else:
            proof.append(level[idx ^ 1].hex())
        level = _next_level(level, algorithm)
        idx //= 2
    return proof


def _digest_bytes(value):
    """Normalize a leaf or neighbor digest to 32 bytes with a clear error."""
    if isinstance(value, dict):
        value = value.get("digest")
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            raise ValueError("digest is not valid hexadecimal")
    else:
        raise TypeError("digest must be hex text, bytes, or a leaf dict")
    if len(raw) != 32:
        raise ValueError("digest must be exactly 32 bytes, got %d" % len(raw))
    return raw


def verify_proof_at(leaf_hex, proof, root_hex, leaf_index, leaf_count=None,
                    algorithm=DEFAULT_ALGORITHM):
    """Position-aware proof verification (leaf side derived from the index).

    ``leaf_count`` is required under v2: the verifier must know the tree size
    to tell a promotion (no sibling consumed) from a truncated proof. Under v1
    it is optional but, when given, bounds the index like the committed leaf
    list does. Malformed input raises ValueError or TypeError instead of being
    compared against a root by accident, because an audit proof that cannot be
    parsed is not evidence of anything.
    """
    _check_alg(algorithm)
    leaf = _digest_bytes(leaf_hex)
    root = _digest_bytes(root_hex)
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or leaf_index < 0:
        raise ValueError("leaf_index must be a non-negative integer")
    if leaf_count is not None:
        if not isinstance(leaf_count, int) or isinstance(leaf_count, bool) or leaf_count < 1:
            raise ValueError("leaf_count must be a positive integer")
        if leaf_index >= leaf_count:
            raise ValueError("leaf_index out of range for leaf_count")
    if algorithm == ALG_V2 and leaf_count is None:
        raise ValueError("leaf_count is required for v2 proof verification")
    if algorithm == ALG_V2:
        cur = _leaf_node(leaf, algorithm)
        idx, size, used = leaf_index, leaf_count, 0
        while size > 1:
            if idx == size - 1 and size % 2:
                pass  # promoted: consume no proof entry at this level
            else:
                if used >= len(proof):
                    raise ValueError("proof is too short for this leaf position")
                sib = _digest_bytes(proof[used])
                used += 1
                cur = _join(cur, sib, algorithm) if idx % 2 == 0 else _join(sib, cur, algorithm)
            idx //= 2
            size = (size + 1) // 2
        if used != len(proof):
            raise ValueError("proof has %d entries but this leaf position needs %d"
                             % (len(proof), used))
        return _wrap_root(cur, leaf_count, algorithm) == root
    cur = leaf
    idx = leaf_index
    for sib_hex in proof:
        sib = _digest_bytes(sib_hex)
        if idx % 2 == 0:
            cur = _join(cur, sib, algorithm)
        else:
            cur = _join(sib, cur, algorithm)
        idx //= 2
    return cur == root


def audit_proof(leaves, index, root_hex=None, algorithm=DEFAULT_ALGORITHM):
    """Build and immediately check a proof, returning the full audit trail.

    ``steps`` records the running digest and which side the sibling occupied at
    each level, so a reviewer can recompute the chain by hand. Under v2 a level
    where the leaf's subtree was promoted appears as ``sibling_side:
    "promoted"`` with no sibling digest.
    """
    _check_alg(algorithm)
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    leaf_hex = leaves[index]["digest"] if isinstance(leaves[index], dict) else leaves[index]
    proof = merkle_proof(leaves, index, algorithm)
    root = root_hex or merkle_root(leaves, algorithm)
    cur = _leaf_node(_digest_bytes(leaf_hex), algorithm)
    idx = index
    size = len(leaves)
    used = 0
    steps = []
    depth = 0
    while size > 1:
        if algorithm == ALG_V2 and idx == size - 1 and size % 2:
            steps.append({"depth": depth, "sibling": None, "sibling_side": "promoted",
                          "before": cur.hex(), "after": cur.hex()})
        else:
            if used >= len(proof):
                raise ValueError("internal proof construction failed")
            sib_hex = proof[used]
            used += 1
            sib = _digest_bytes(sib_hex)
            side = "right" if idx % 2 == 0 else "left"
            nxt = _join(cur, sib, algorithm) if side == "right" else _join(sib, cur, algorithm)
            steps.append({"depth": depth, "sibling": sib_hex, "sibling_side": side,
                          "before": cur.hex(), "after": nxt.hex()})
            cur = nxt
        idx //= 2
        size = (size + 1) // 2
        depth += 1
    wrapped = _wrap_root(cur, len(leaves), algorithm)
    valid = verify_proof_at(leaf_hex, proof, root, index, len(leaves), algorithm)
    return {
        "index": index,
        "leaf": _digest_bytes(leaf_hex).hex(),
        "proof": proof,
        "leaf_count": len(leaves),
        "algorithm": algorithm,
        "expected_root": _digest_bytes(root).hex(),
        "computed_root": wrapped.hex(),
        "valid": valid and wrapped == _digest_bytes(root),
        "steps": steps,
    }


def leaf_digest_for_pixels(pixels, width, channels, x, y, w, h):
    """Digest one rectangle directly, without rereading a PNG from disk."""
    return sha256_hex(block_bytes(pixels, width, channels, x, y, w, h))


def tamper_map(committed, current):
    """Compare two leaf lists by position and return the changed indices.

    Both inputs may be leaf dicts or plain hex digests. A length difference is
    reported rather than silently truncating the comparison.
    """
    a = [_digest_bytes(v) for v in committed]
    b = [_digest_bytes(v) for v in current]
    if len(a) != len(b):
        raise ValueError("leaf list lengths differ: %d vs %d" % (len(a), len(b)))
    return [i for i in range(len(a)) if a[i] != b[i]]
