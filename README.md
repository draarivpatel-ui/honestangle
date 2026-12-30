# HonestAngle

Cryptographic pixel provenance for rendered images. HonestAngle commits an image
block by block under SHA-256 into a Merkle root receipt. Any later image verifies
against that receipt, and changed blocks are localized exactly, so untouched
regions can be told apart from re-rendered ones.

**Live workbench: <https://aariv.xyz/honestangle/demo/>.** Open it in any
browser and press **2 Localized splice** in the forgery lab to see exactly which
blocks of an edited image no longer match the receipt. Nothing is uploaded, and
the page makes no external request.

## Why it exists

Image pipelines routinely re-encode a whole picture even when only a small area
was edited. A viewer cannot tell which pixels survived that trip. HonestAngle
takes on the half of the problem that tooling leaves open: once an image has
been receipted, it can state, cryptographically and at block resolution, which
parts of a later image still match the committed original and which parts were
changed.

## How it works

The core is pure Python standard library, with zero pip dependencies, so
provenance hashing is reproducible on a bare Python install.

1. **PNG IO.** `honestangle/pngio.py` reads and writes PNG in RGB8 and RGBA8,
   non-interlaced, using only `struct` and `zlib`. The reader decodes all five
   scanline filter types, validates chunk CRCs and framing, and rejects loudly
   anything it cannot read exactly, such as interlaced files, duplicate headers,
   corrupt compressed data or 16-bit depth. `png_metadata` reports header facts
   without decoding pixels.
2. **Block hashing.** `honestangle/hashing.py` splits the image into a grid of
   blocks, 16 pixels by default and configurable, and digests each block's raw
   bytes with SHA-256. The leaf digests build a Merkle root under a
   domain-separated construction (`sha256-block-merkle-v2`): leaf nodes hash
   `SHA256(0x00 || block digest)`, internal nodes hash
   `SHA256(0x01 || left || right)`, and the committed root wraps the leaf
   count, so an internal digest can never masquerade as a leaf, an odd tail
   node is promoted instead of duplicated, and a proof cannot replay under a
   different tree-size claim. Digest inputs are strictly validated as 32-byte
   hex, proofs are position-aware and checked against the committed leaf
   count, and `audit_proof` emits a self-checked inclusion trail with the
   running hash and sibling side at every level. Receipts written by earlier
   versions still verify under the original `sha256-block-merkle` algorithm,
   which the code keeps for compatibility.
3. **Receipts.** `honestangle/receipt.py` writes a JSON receipt holding the
   image SHA-256, dimensions, channels, block size, block count, grid shape,
   Merkle root, a separate digest of the leaf list, the full leaf digest list, a
   note, a UTC timestamp, and `receipt_sha256`, a self-integrity digest computed
   over every other field. `receipt_validation_errors` names the exact field
   that was altered instead of just reporting a checksum mismatch.
4. **Verification.** `honestangle/verify.py` validates the receipt shape and
   self-integrity digest before decoding pixels. It checks that the committed
   leaf list still hashes to the committed Merkle root, compares every block,
   and cross-checks the whole-file digest when all blocks match. Verdicts are
   `VERIFIED`, `TAMPERED`, `REGENERATED`, `DIMENSIONS_MISMATCH`,
   `IMAGE_UNREADABLE` and `RECEIPT_INVALID`. A localized result carries every
   changed block with its row, column and pixel rectangle.
5. **Forensics.** `honestangle/analysis.py` turns a localized result into a
   report: pixel bounding box, four-neighbour connected regions, row and column
   activity histograms, coarsened heatmap cells, an area-weighted centroid and
   an explainable severity grade that combines tamper ratio with fragmentation.

## Install and run

Python 3.9 or newer. Clone this repository and run from its root. Nothing to
install. Node.js is needed only for the browser viewer's DOM test harness.

Create a receipt for an image.

```
python3 -m honestangle.cli init image.png -o receipt.json --block 32
```

Verify any later image against it.

```
python3 -m honestangle.cli verify check.png --receipt receipt.json --json-out results.json --csv-out results.csv --merge
```

`verify` prints the verdict, severity grade, matched and changed block counts,
the changed bounding box, the connected region count, and the pixel rectangle
of every changed block up to `--max-rects` (20 by default). `--merge` joins
horizontal runs into wider rectangles. `--json-out` writes the full per-block
result plus the forensic report as JSON, and `--csv-out` writes a deterministic
per-block table. Output files are written atomically. The exit code is 0 for
`VERIFIED`, 1 for any other verdict, 2 when the receipt itself fails its
self-integrity check, and 3 for an unreadable input or a bad argument.

Three review commands support review without re-running the whole pipeline.

```
python3 -m honestangle.cli inspect --receipt receipt.json --image image.png
python3 -m honestangle.cli proof --receipt receipt.json --index 3 --json-out proof.json
python3 -m honestangle.cli report results.json --factor 2 --json-out report.json
```

`inspect` summarizes a receipt and reports shape and integrity errors. `proof`
emits and self-checks a Merkle inclusion proof for one block, printing each
level of the chain. `report` recomputes the forensic report from an existing
results file at a chosen coarsening factor. Receipt JSON input is bounded
to 64 MiB and 64 nested containers. Excessively nested receipts are refused
before decoding and exit 3 as an input error on every supported Python
version.

Run the test suite.

```
python3 -m unittest discover -s tests
```

The same Python cases can also run with pytest, installed separately as a
verification dependency.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install pytest==8.4.2
.venv/bin/python -m pytest -q -p no:cacheprovider --import-mode=importlib
```

**284 Python tests and 213 headless DOM checks pass, 0 fail.** These cover PNG
round trips for all five filter types, strict CRC and framing rejection, block
grid invariants across many sizes, both Merkle constructions with their forgery
and rejection cases, receipt determinism and tamper diagnosis, every verdict,
forensic geometry, CLI subcommands, deterministic Merkle-v2 proof vectors,
malformed and resealed receipts, adversarial file paths, and JS-Python
cross-checks that run the browser build inside Node and compare digests.
`npm test` runs both suites; `node tests/demo_dom_harness.js` runs the DOM
harness on its own.

## Receipts

A receipt is one JSON file, deterministic for the same image and block size
except for the timestamp and note. A receipt for a 512 by 512 image at block
size 32 has 256 leaf digests, one per block.

```json
{
  "tool": "honestangle",
  "tool_version": "2.2.0",
  "algorithm": "sha256-block-merkle-v2",
  "image_sha256": "...",
  "width": 512,
  "height": 512,
  "channels": 3,
  "block_size": 32,
  "block_count": 256,
  "merkle_root": "...",
  "leaf_digests": ["... one digest per block ..."],
  "note": "...",
  "grid_rows": 16,
  "grid_cols": 16,
  "leaf_digest_sha256": "...",
  "created_utc": "...",
  "receipt_sha256": "..."
}
```

The Merkle root is the compact commitment. The full `leaf_digests` list is what
enables exact localization, because each block is compared individually.
`receipt_sha256` covers every other field, so an edit without recomputing the
checksum, the leaf list included, breaks the self-integrity check. `leaf_digest_sha256` gives a
second, nameable signal when the leaf list itself was replaced.

## The GPU run

`comfyui/run_gpu.py` performs a full provenance run against a local ComfyUI
install, end to end.

1. Clones ComfyUI (the resolved commit is recorded in the receipt) and installs
   its requirements.
2. Downloads the inpainting checkpoint `sd-v1-5-inpainting.ckpt`, about 4.4 GB.
3. Generates a deterministic 512 by 512 original with the built-in scene
   generator, plus a rectangular inpaint mask, both written locally with no
   external assets.
4. Starts ComfyUI and submits an API-format inpaint workflow over HTTP with a
   fixed seed, then saves the generated output.
5. Runs `honestangle init` on the original and `honestangle verify` on the
   ComfyUI output.
6. Writes `receipts/gpu_run_receipt.json`, `receipts/gpu_run_results.json` and
   `receipts/job_receipt.json`, the last holding SHA-256 hashes of every
   artifact together with job metadata such as the ComfyUI commit, the weight
   file name and its license, and the workflow prompt id.

The committed records describe a local Apple Silicon GPU (MPS backend) run at
ComfyUI commit `19ae172bff6c9e4c738e7f2e00fe087f5b5b46ab`, prompt id
`b6819013-e30e-44a1-be08-cc2babf5eeb0`. The verdict was `REGENERATED`: all 256
blocks changed. That result is exactly what byte-level provenance should report
for a full diffusion round trip, because the inpaint pipeline re-encodes the
whole image through the VAE, so even pixels outside the mask come back with
slightly different bytes. Localization of a surgical edit, where only the
touched blocks change, is demonstrated by the CLI example above and by the
test suite; the GPU run demonstrates the other honest pole, detecting that
nothing in a processed image is byte-identical to the original.

The archived receipt and results checksums match `receipts/job_receipt.json`.
The original PNG, mask, processed PNG and execution log are not present in this
repository, so the GPU execution and image comparisons were not independently
reproduced in this audit. Current verification uses synthetic images and the
local CLI tests.

## The demo

`demo/index.html` is a self-contained provenance workbench. Open it in any
browser; there is no server and nothing is uploaded, and a Content Security
Policy forbids any request the page might try to make. Everything the page
computes is done by its own pure-JavaScript SHA-256 and Merkle-v2
implementations, which are pinned to the same known-answer vectors as the
Python package.

The **judge demo** sits in the page header next to a one-sentence statement of
the problem. **Run 30s Judge Demo** replays the six attacks on the real
verifier, roughly one every three seconds, ends on the localized splice with
one changed tile open in the inspector, and fills a live proof card with values
computed during that run: each verdict, the number of tamper classes flagged,
the changed-block count and tamper ratio of the splice, the in-page self-test
count and the custody seal. Pressing the button again during a run skips the
remaining pauses, running a scenario by hand stops the demo, and a visitor who
prefers reduced motion gets every stage at once.

The repository root holds `index.html`, a small page that forwards to the
workbench, and `.nojekyll`, which tells GitHub Pages to publish the files
unchanged, with no theme and no third-party script. Both pages carry Open
Graph and Twitter preview tags, and `preview.png` is the image they advertise:
a 1200 by 630 capture of the forgery lab after a localized splice.

The **forgery lab** runs six deterministic provenance attacks against the real
verifier pipeline: an authentic original (`VERIFIED`), a localized splice that
lights exactly the touched grid tiles red (`TAMPERED`), a global regrade drift
(`REGENERATED`), a crop that is refused before block math
(`DIMENSIONS_MISMATCH`), a resealed forged Merkle bundle whose recomputed root
no longer matches the committed one (`RECEIPT_INVALID`), and a receipt
metadata edit that breaks the canonical seal (`RECEIPT_INVALID`). Every run
shows the committed raster, the presented raster and a clickable block-grid
heatmap. Clicking a tile opens the inspector: its row and column, the
committed and presented leaf digests, and the full Merkle inclusion path,
step by step, including the promoted levels an odd tree produces.

The **chain-of-custody audit** logs every lab run and every loaded proof, then
exports a digest-sealed report as JSON, CSV or Markdown. The seal is a SHA-256
over the canonical report body, so pasting a report back and pressing verify
replays the check in page, and the tamper demo shows a single flipped verdict
failing the seal. The seal is a deterministic self-integrity checksum, not a
certificate-authority signature and not hardware custody. Each scenario can
also be bookmarked: the page encodes the current run as `#ha=<scenario>` in
the URL hash.

A **self-test runner** executes the page's own suite in the open: FIPS 180-4
SHA-256 known-answer vectors, Merkle-v2 construction and inclusion proofs,
single-bit leaf flip rejection, phantom index rejection, exact localized
block-edit coordinates, canonical receipt sealing, custody seal replay and
CSV injection escaping.

The classic **proof viewer** remains below the lab: drop in the original
image, the image to check, and the results JSON written by `--json-out`, or
press **Show synthetic sample** for a built-in proof of an edited region. It
validates the results file before rendering, reports clear errors for missing
files, malformed JSON or inconsistent block data, and draws the original, the
checked image and a provenance map with changed blocks lit. Overlay, heatmap
and mask views are available, plus 2x and 4x coarsening, an opacity control, a
dashed bounding box, row and column activity strips, a connected-region
table, written findings and downloadable report JSON and blocks CSV files.
Single-key shortcuts for the views and downloads sit behind an on-page keys
toggle and never fire while typing in a control. The page recomputes its
regions and heatmap from the verifier's block data; the Python CLI remains
the verifier of record.

## What is proven, and what is not

### What is proven

Byte-exact block provenance between two images, relative to a receipt created
by this tool. A later image that matches the receipt everywhere returns
`VERIFIED`. Where bytes differ, the changed blocks are named at pixel
resolution. Receipt consistency is checked as well. Edits to a receipt or its
leaf list are refused when they break the stored checksum or the leaf-to-root
check. Under the v2 construction, an internal Merkle node cannot be replayed as
a leaf and an odd tail carries no phantom sibling, so a proof cannot be
extended or relocated within the committed tree. The receipt is unsigned. An
attacker can replace the image and receipt and recompute every digest, so
authenticity requires a separately trusted receipt or digest. The local
timestamp does not prove a creation time.

### What is not claimed

- HonestAngle does not detect provenance for images that never had a receipt.
  A receipt must exist from the moment of generation onward.
- It is not a watermark detector. It compares an image against a receipt; it
  does not fingerprint arbitrary images or infer how an image was made.
- The severity grades, connected regions and heatmap are diagnostics derived
  from block results, not a judgement about intent or authorship.

## License

The code is released under the Apache License 2.0, copyright 2026 Aariv Patel.
See `LICENSE`.

The inpainting checkpoint is not part of this repository. Its weights are
published under the CreativeML Open RAIL-M license, and their use in the GPU
run follows that license.

## Repository layout

```
index.html     forwards the repository root to the workbench
.nojekyll      tells GitHub Pages to publish the files without a theme
preview.png    link preview image of the forgery lab, 1200 by 630
honestangle/   core package, pngio, hashing, receipt, verify, analysis, cli, scene
tests/         284 Python cases, a Node harness with 213 DOM checks, and a CDP browser audit
demo/          self-contained provenance workbench with forgery lab and proof viewer
comfyui/       GPU run script
receipts/      written by the GPU run
```

## November 22 local verification

284 Python cases passed, 0 failed, 0 skipped. The standalone Node harness
passed 213 DOM checks. One Python case runs that same harness, so these are
separate runner counts with repeated coverage. The v2 Merkle construction is
pinned by dedicated tests, including the two forgery paths the original
construction left open: an internal node digest replayed as a leaf, and a
proof replayed at the phantom index created by odd-node duplication.

`tests/browser_audit.mjs` drives the workbench in headless Chromium over raw
CDP at 1440 by 900 and 390 by 844: 60 checks pass, covering every forgery
scenario through real pointer input, tile inspection, the self-test runner
and the sealed custody export, with zero console errors, zero page errors,
zero external requests and no horizontal overflow.

`python3 -m unittest discover -s tests` and `node tests/demo_dom_harness.js`
need no package installation. The optional pytest runner needs pytest.
Test fixture file handles are now closed through pathlib reads and writes.
The compliance walk excludes installed dependencies. Receipts check internal
consistency and require a separately trusted digest for authenticity.

Verification environment. Node v26.8.1 and Python 3.9.6, with pytest 8.4.2
for Python test files where present. The workbench page was loaded in headless
Chromium at 1440 by 900 and 390 by 844 with zero console and zero page errors.

## AI assistance

AI coding tools wrote most of the code and tests.
