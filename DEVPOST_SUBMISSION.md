# HonestAngle

Cryptographic pixel provenance for rendered images. HonestAngle commits an image
block by block under SHA-256 into a Merkle root receipt, then verifies a later
image against that receipt and names exactly which blocks changed.

**Live workbench** <https://aariv.xyz/honestangle/demo/>

## Inspiration

An image can look unchanged and still differ in every byte. A render pipeline
that edits one rectangle often re-encodes the whole frame, so a visual
comparison cannot say which regions are original and which were rewritten. We
wanted a tool that answers that question exactly, at block resolution, on a bare
Python install, with no service to trust and no dependency to install.

## What it does

HonestAngle takes on the half of the provenance problem that tooling leaves
open. Once an image has a receipt, the tool can state, cryptographically and at
block resolution, which parts of a later image still match the committed
original and which parts were changed.

- **Receipt.** `init` splits a PNG into a grid of blocks, 16 pixels by default,
  digests each block with SHA-256 and commits the digests in a Merkle tree. The
  receipt records the image digest, the dimensions, the block size, the grid
  shape, the full list of block digests, the Merkle root and a self-integrity
  digest over every other field.
- **Verification.** `verify` validates the receipt before it reads a single
  pixel, then compares the later image block by block. It returns one of six
  verdicts, `VERIFIED`, `TAMPERED`, `REGENERATED`, `DIMENSIONS_MISMATCH`,
  `IMAGE_UNREADABLE` or `RECEIPT_INVALID`, and names every changed block with
  its row, column and pixel rectangle.
- **Forensics.** A localized result becomes a report with a bounding box,
  four-neighbour connected regions, row and column activity strips, a coarsened
  heatmap, an area-weighted centroid and an explainable severity grade.
- **Review without a re-run.** `inspect` explains a receipt, `proof` emits a
  self-checked Merkle inclusion chain for one block, and `report` recomputes the
  forensic analysis from an existing results file at a chosen coarsening.
- **Forgery lab.** The browser workbench runs six deterministic attacks against
  the real verifier, an authentic original, a localized splice, a global
  regrade, a crop, a resealed forged Merkle bundle and a receipt metadata edit.
  Clicking any tile of the block grid shows its committed and presented leaf
  digests and the full Merkle path up to the committed root.
- **Chain-of-custody audit.** The page logs every lab run and exports a
  digest-sealed report as JSON, CSV or Markdown. Pasting the report back and
  pressing **Verify report seal** replays the check in the page.
- **One-click judge demo.** A **Run 30s Judge Demo** button sits in the page
  header beside a one-sentence statement of the problem. One press replays the
  six attacks on the real verifier, opens one changed tile, and fills a live
  proof card with values computed during that run: each verdict, how many
  tamper classes were flagged, the changed-block count and tamper ratio of the
  localized splice, the in-page self-test count and the custody seal.

Everything in the browser workbench runs in the page. Nothing is uploaded, the
page makes no external request, and a Content Security Policy forbids any
request the page might try to make.

## How we built it

The core is the Python standard library and nothing else, so provenance hashing
is reproducible on a bare Python install.

- `honestangle/pngio.py` reads and writes PNG in RGB8 and RGBA8 using only
  `struct` and `zlib`. It decodes all five scanline filter types, validates
  chunk CRCs, ordering and framing, and rejects anything it cannot read exactly.
- `honestangle/hashing.py` builds block digests and a domain-separated Merkle
  tree, `sha256-block-merkle-v2`. Leaf nodes hash `SHA256(0x00 || block digest)`
  and internal nodes hash `SHA256(0x01 || left || right)`, an odd tail node is
  promoted instead of duplicated, and the committed root wraps the leaf count.
- `honestangle/receipt.py` writes canonical JSON with sorted keys, so the
  self-integrity digest is stable across machines.
- `honestangle/verify.py` checks the receipt shape and self-integrity digest
  before decoding pixels, confirms that the block list still hashes to the
  committed root, and cross-checks the whole-file digest.
- `honestangle/analysis.py` is pure arithmetic over the block list, so every
  number in the report can be recomputed from the results file alone.

The workbench has no framework. Its own pure-JavaScript SHA-256 and Merkle-v2
code is pinned to the same known-answer vectors as the Python package, and
cross-check tests run the browser build inside Node and compare digests with
Python. GitHub Actions runs the unit and DOM suites on every push and pull
request, and CodeQL scans the Python weekly.

## Challenges

Several failure modes first hid behind plausible results. The first PNG reader
did not check chunk CRCs, so a corrupt file could be hashed as if it were
intact. A receipt with the wrong shape could reach the pixel comparison and
produce a misleading `TAMPERED` verdict. A re-encoded file with identical
pixels but different container bytes could look `VERIFIED` against a whole-file
digest. Each case is now refused explicitly and pinned by a test.

The deeper problem sat inside the Merkle tree. The original construction hashed
internal nodes and leaves the same way, so the digest of two blocks could be
replayed as a third block and still verify against the committed root.
Duplicating an odd tail node let one block prove itself at two different
positions. Version 2.2.0 closes both paths with domain separation, a promoted
odd tail and a root that wraps the leaf count, and tests pin both forgery
attempts so they fail. Receipts written by earlier versions still verify under
the original algorithm.

The viewer needed the same discipline. It validates the results file field by
field before it draws anything, fails closed to a clean state on any load error,
drops a stale load that resolves after a newer import, and reports a clear
message instead of a blank canvas.

## Accomplishments

- A Merkle construction in which an internal node digest cannot be replayed as a
  leaf, an odd tail carries no phantom sibling, and a proof cannot replay under
  a different leaf count or block index.
- Exact localization on grids that are not powers of two. On a 37 by 29 image
  at block size 16, every block, partial edge blocks included, localizes to
  itself and nothing else.
- Strict PNG handling for all five filter types, with CRC, framing and depth
  checks that reject corrupt input instead of hashing it.
- Receipts that name the altered field when edited, with exit codes that
  separate a verdict from an integrity failure or an input error.
- A workbench that demonstrates the cryptanalysis live, with six attacks, a
  sealed custody log and a self-test runner that executes the SHA-256 and
  Merkle-v2 vectors in the page.

## What we learned

- A provenance tool is only as strict as its weakest decoder. Hashing bytes that
  were decoded loosely proves nothing.
- A standard Merkle tree is not enough on its own. Without domain separation,
  second-preimage attacks are simple to construct and easy to miss.
- Validation belongs before computation. Checking a receipt's shape and seal
  before any pixel math removes a whole class of misleading verdicts.
- The most convincing proof of a forgery lab is a forgery that fails for the
  right reason, which is why each scenario states the exact check that refused
  it.

## What's next

Signed receipts with key rotation, streaming verification for very large
images, a perceptual comparison layer that is clearly labelled as non-exact,
and one export that bundles the receipt, results, proof trail and report into a
single auditable archive.

## Verification

All counts below were reproduced on December 3 and December 4, 2026 on Node
v26.8.1, Python 3.15.2 for the unit suite and pytest 9.2.0 on Python 3.13.

| Check | Result | Command |
| --- | --- | --- |
| Python unit, invariant, regression and CLI tests | 284 pass, 0 fail | `python3 -m unittest discover -s tests` |
| The same Python tests under pytest | 284 pass, 20 subtests pass | `pytest -q` |
| Headless DOM checks on the workbench | 213 pass, 0 fail | `node tests/demo_dom_harness.js` |
| Headless Chromium audit at 1440x900 and 390x844 | 60 checks pass, 0 fail | `node tests/browser_audit.mjs` |
| In-page cryptographic self-tests | 27 of 27 pass | **Run self-tests** in the workbench |
| Forgery lab scenarios | 6 of 6 reach their stated verdict | **Run all six** in the workbench |
| Runtime dependencies | 0 | `package.json`, standard library imports only |
| Requests made by the workbench page to other sites | 0 | Browser developer tools, Network panel |
| Link preview image | 1200 by 630 PNG, captured from the workbench | `preview.png` |

One Python case runs the Node harness, so the Python and DOM counts overlap in
coverage while remaining separate runner counts. The Chromium audit drives every
scenario through real pointer input and confirms zero console errors, zero page
errors, zero external requests and no horizontal overflow at both viewports.

The suite needs no package installation. The optional pytest runner needs pytest.

### The archived GPU run

`comfyui/run_gpu.py` performs a full run against a local ComfyUI install. It
generates a deterministic 512 by 512 original with a rectangular inpaint mask,
asks ComfyUI to inpaint it, then runs `init` on the original and `verify` on the
output. The archived verdict is `REGENERATED`, with 256 of 256 blocks changed.
That is the honest result for a full diffusion round trip, because the pipeline
re-encodes the whole image and even pixels outside the mask come back with
different bytes. A surgical edit, where only the touched blocks change, is what
the localized splice in the forgery lab and the CLI example demonstrate.

That run was recorded at tool version 2.0.0 under the original
`sha256-block-merkle` algorithm. The original, mask and output images and the
run log are not in the repository, so the image comparison cannot be inspected
here. The two archived JSON records still match the SHA-256 values stored in
`receipts/job_receipt.json`, which we recomputed on December 3, 2026.

## Limits we state up front

- The receipt is unsigned. An attacker who replaces both the image and the
  receipt and recomputes every digest produces an internally consistent bundle,
  so a trusted copy of the original receipt or its digest must be held
  separately.
- HonestAngle does not detect provenance for images that never had a receipt,
  and it is not a watermark detector.
- Severity grades, connected regions and the heatmap are diagnostics derived
  from block results, not a judgement about intent or authorship.
- The timestamp in a receipt is a local clock value, not a trusted time
  attestation.
- The workbench recomputes its display from the verifier's block data. The
  Python CLI remains the verifier of record.

## Judge demo

The guided route takes about half a minute.

1. **0 to 6 seconds:** Open <https://aariv.xyz/honestangle/demo/>. Read the
   one-sentence problem statement in the page header, then press
   **Run 30s Judge Demo** once.
2. **6 to 21 seconds:** The workbench replays the six attacks on the real
   verifier, roughly one every three seconds, and ends on the localized splice
   with one changed tile open in the inspector. Each verdict appears in the
   live proof card as it is computed, and every run appends a row to the
   chain-of-custody table. Press the button again to skip the remaining pauses.
3. **21 to 30 seconds:** Read the proof card. It reports how many of its six
   checks passed, how many tamper classes were flagged, the changed-block count
   and tamper ratio of the splice, the in-page self-test count and the custody
   seal, all computed during that run.

The same steps by hand:

1. The page opens on the first scenario, which runs on its own and reads
   `VERIFIED`, with 64 of 64 blocks matched.
2. Press **2 Localized splice**. The verdict flips to `TAMPERED`, exactly the
   12 touched tiles light up, and the status line reads 52 / 64 matched, 12
   changed, tamper ratio 18.75%.
3. Click any lit tile. The inspector shows its row and column, the committed
   and presented leaf digests and the Merkle inclusion path to the root.
4. Press **5 Forged Merkle bundle**. A fully resealed forgery still fails at the
   root and reads `RECEIPT_INVALID`.
5. Press **Export report JSON** to download the sealed report, paste its text
   into the custody box and press **Verify report seal**. Then press
   **Tamper demo** and watch one flipped verdict break the seal.
6. Press **Run self-tests** and watch 27 of 27 vectors pass in the page.
7. For an end-to-end check on your own file, run the two commands below.

```
python3 -m honestangle.cli init image.png -o receipt.json --block 32
```

Edit one rectangle in `image.png` and save it as `check.png`.

```
python3 -m honestangle.cli verify check.png --receipt receipt.json --json-out results.json
```

Then load `image.png`, `check.png` and `results.json` in the workbench with
**Load files**.

## Links

- Live workbench, <https://aariv.xyz/honestangle/demo/>. The bare repository
  address, <https://aariv.xyz/honestangle/>, forwards to it.
- Link preview image of the forgery lab, `preview.png` in this repository.
- Source and test suite, see the `README.md` in this repository.
- License, Apache License 2.0, see `LICENSE`.
- Security policy, see `SECURITY.md`.
