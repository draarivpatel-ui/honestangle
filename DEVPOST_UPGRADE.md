# HonestAngle: prove which pixels survived

## Inspiration

An image can look unchanged and still be different in every byte. A render
pipeline that touches one rectangle often re-encodes the entire frame, so a
visual comparison cannot say which regions are original. We wanted a tool that
makes that distinction exact, inspectable and reproducible on a bare Python
install, with no service to trust and no dependency to install.

## What it does

HonestAngle commits an image block by block under SHA-256 into a Merkle root
receipt. A later image is checked against that receipt. Where bytes differ, the
viewer names the changed blocks at pixel resolution and turns them into a
forensic report: a bounding box, connected regions, row and column activity
strips, a coarsened heatmap, an area-weighted centroid and an explainable
severity grade.

Five commands cover the review path. `init` writes a receipt, `verify` compares
an image and exports the full result, `inspect` explains a receipt without the
image, `proof` emits a self-checked Merkle inclusion chain for one block, and
`report` recomputes the forensic analysis from an existing results file. The
browser workbench loads two PNGs and a results JSON, validates the input,
draws overlay, heatmap and mask views, and downloads the report.

The workbench also runs a live forgery lab. Six deterministic attacks play out
against the real verifier: an authentic original, a localized splice, a global
regrade, a crop, a resealed forged Merkle bundle and a receipt metadata edit.
The block-grid heatmap is clickable; each tile shows its committed and
presented leaf digests and the full Merkle inclusion path. A chain-of-custody
audit logs every run and exports a digest-sealed report whose seal any judge
can replay in the page, and an in-page self-test runner executes the
SHA-256 and Merkle-v2 known-answer vectors live.

## How we built it

The core is pure Python standard library. `honestangle/pngio.py` reads and writes RGB8 and
RGBA8 PNGs with `struct` and `zlib`, decodes all five scanline filters and
validates chunk CRCs, ordering and framing. `honestangle/hashing.py` builds block digests
and a domain-separated Merkle root (0x00 leaf prefix, 0x01 node prefix, odd
tail promoted, leaf count folded into the committed root) with position-aware
inclusion proofs.
`honestangle/receipt.py` canonicalizes JSON with sorted keys so the self-integrity digest is
stable. `honestangle/verify.py` checks the receipt before it reads any pixels.
`honestangle/analysis.py` is pure arithmetic over the block list, so every number in the
viewer can be recomputed from the results file alone.

The browser viewer has no framework and makes no network request. Its own
pure-JavaScript SHA-256 and Merkle-v2 code matches the Python construction
byte for byte on shared vectors. Its fake DOM test harness evaluates the real
page script inside Node's `vm` and asserts rendering, geometry, validation
failures and control interactions, and a raw-CDP audit drives the page in
headless Chromium with real pointer input.

## Challenges

Several failure modes hid behind plausible results. A PNG with a corrupt CRC
used to be accepted, so a strict decoder could disagree with the provenance
hash. A digest that was not 32 bytes of hex could be compared against a root by
accident. A receipt with the wrong shape could reach the pixel comparison and
produce a misleading TAMPERED verdict. A re-encoded file with identical pixels
but different container bytes could look VERIFIED against a whole-file digest.

All of those are now refused explicitly. Chunk framing and CRCs are strict.
Digest inputs are normalized and validated. Receipts are checked structurally
and cryptographically before decoding, including grid math that must agree
with the stated dimensions and block size. A whole-file digest cross-check
catches changes outside the pixel grid. The CLI explains which receipt field
was altered, and exit codes separate verdicts from integrity and input errors.

The deeper problem sat inside the Merkle tree itself. The original
construction hashed internal nodes and leaves the same way, so the digest of
two leaves could be replayed as a third leaf and verify against the committed
root, and duplicating an odd tail node let one leaf prove itself at two
different positions. Version 2.2.0 closes both paths: leaf and internal nodes
hash under separate domain prefixes, the odd tail is promoted instead of
duplicated, and the committed root wraps the leaf count so a proof cannot
replay under a different tree-size claim. Earlier receipts keep verifying
under their original algorithm.

The viewer also needed work. Its old drop handler assumed two PNGs and a JSON
file would always arrive together and silently did nothing otherwise. It now
validates the results schema field by field, fails closed to a clean state on
any load error, drops stale loads that resolve after a newer import, reports
clear errors, offers three view modes with keyboard shortcuts behind a keys
toggle, and adjusts its layout for narrow screens.

## Accomplishments

- A domain-separated Merkle construction where an internal node digest cannot
  be replayed as a leaf, an odd tail carries no phantom sibling, and both
  forgery paths open under the original scheme are pinned by regression tests.
- Receipts commit the leaf list under both `receipt_sha256` and a separate
  `leaf_digest_sha256`, plus the grid shape, so tampering is nameable; receipt
  files and every export are written atomically.
- Merkle proofs carry an auditable step-by-step trail with the running digest
  and sibling side at every level, are self-checked before being emitted, and
  verify against the committed leaf count.
- Forensic analysis finds four-neighbour connected regions, bounding boxes,
  activity histograms, coarsened heatmap cells and a severity score that
  combines tamper ratio with fragmentation.
- Every block on a non-power-of-2 grid (37 by 29 at block 16, partial edge
  blocks included) is checked to localize exactly itself, plus single-pixel
  edits, block sizes from 1 to larger-than-image, and RGBA grids.
- Every filter type, every odd edge size and nine block sizes are exercised in
  invariant tests; the grid is checked to cover each pixel exactly once.

## Verification numbers

Verified on Node v26.8.1 and Python 3.9.6 with:

```sh
python3 -m unittest discover -s tests
.venv/bin/python -m pytest -q -p no:cacheprovider --import-mode=importlib
node tests/demo_dom_harness.js
node tests/browser_audit.mjs
```

**284 Python tests passed, 0 failed, 0 skipped. 211 headless DOM checks passed,
0 failed. 60 headless Chromium checks passed, 0 failed.**

| Check | Verified coverage |
| --- | --- |
| Python unit, invariant, regression and CLI tests | 284 |
| Headless viewer DOM checks | 211 |
| Headless Chromium workbench checks (1440x900 and 390x844) | 60 |
| Forgery lab scenarios exercised end to end | 6 |
| In-page cryptographic self-tests | 27 |
| PNG scanline filter types round tripped | 5 |
| Strict corruption cases rejected | 10 |
| Merkle forgery paths tested and closed | 2 |
| Merkle inclusion proofs checked | Every leaf on odd, even and image grids |
| Odd-grid block edits localized exactly | 6 of 6 blocks |
| Block sizes verified end to end | 1 to larger-than-image |
| CLI subcommands exercised | 5 |
| Runtime dependencies | 0 |

The archived GPU records report the `REGENERATED` verdict: all 256
committed blocks changed after a full diffusion round trip. Surgical edits are
demonstrated by the CLI and the suite. Diagnostic grades are derived from block
results and are not a statement about intent or authorship.

The receipt is an unsigned commitment. A fully replaced bundle with recomputed
checksums can be internally consistent, so a trusted copy of the original
receipt or its digest must be held separately. The timestamp is a local clock
value, not a trusted time attestation. The GPU images and run log are absent;
this audit verifies the archived JSON checksums and synthetic test cases.

## What's next

Add signed receipts with key rotation, streaming verification for very large
images, a perceptual comparison layer that is clearly labeled as non-exact, and
an export that bundles the receipt, results, proof trail and report into one
auditable archive.

## Judge demo

Open `demo/index.html` and press **2 Localized splice**: the block grid lights
the exact edited tiles red while the rest stay green. Click any tile to see
its committed and presented leaf digests and the Merkle inclusion path up to
the committed root. Run **5 Forged Merkle bundle** to watch a fully resealed
forgery still fail at the root, then export the custody report, paste it back,
press **Verify report seal**, and try **Tamper demo** to watch one flipped
verdict break the seal. The **Run self-tests** button executes the page's own
SHA-256 and Merkle-v2 vector suite live. Then press **Show synthetic sample**
for the classic proof viewer, and switch between overlay, heatmap and mask
views. `init` on any PNG, edit one rectangle, `verify --json-out results.json`
and load all three files for a real end-to-end check.

## November 22 local verification

284 Python cases passed, 0 failed, 0 skipped. The standalone Node harness
passed 211 DOM checks. One Python case runs that same harness, so these are
separate runner counts with repeated coverage. `tests/browser_audit.mjs`
drove the workbench in headless Chromium at 1440 by 900 and 390 by 844: 60
checks, all passing, with zero console errors, zero page errors, zero external
requests and no horizontal overflow.

`python3 -m unittest discover -s tests` and `node tests/demo_dom_harness.js`
need no package installation. The optional pytest runner needs pytest.
Test fixture file handles are now closed through pathlib reads and writes.
The compliance walk excludes installed dependencies. Receipts check internal
consistency and require a separately trusted digest for authenticity.

Verification environment. Node v26.8.1 and Python 3.9.6, with pytest 8.4.2
for Python test files where present. The workbench page was loaded in headless
Chromium at 1440 by 900 and 390 by 844 with zero console and zero page errors.
