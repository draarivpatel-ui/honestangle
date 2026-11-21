"""HonestAngle command line: init, verify, inspect, proof, report. Stdlib only."""
import argparse
import json
import sys

from .analysis import analyze
from .hashing import audit_proof, merkle_root
from .pngio import PngError, png_metadata
from .receipt import (atomic_write_text, create_receipt, load_receipt,
                      receipt_intact, receipt_summary,
                      receipt_validation_errors, write_receipt)
from .verify import (changed_rects, merged_rects, result_csv, result_json,
                     validate_receipt, validate_result_shape, verify_image)


def cmd_init(args):
    try:
        receipt = create_receipt(args.image, block_size=args.block, note=args.note or "")
    except (PngError, OSError, ValueError, MemoryError) as exc:
        print("error: cannot receipt %s: %s" % (args.image, exc), file=sys.stderr)
        return 3
    try:
        write_receipt(receipt, args.out)
    except OSError as exc:
        print("error: cannot write receipt %s: %s" % (args.out, exc), file=sys.stderr)
        return 3
    print("receipt written: %s" % args.out)
    print("  image sha256 : %s" % receipt["image_sha256"])
    print("  merkle root  : %s" % receipt["merkle_root"])
    print("  blocks       : %d (%dpx, %dx%d grid)"
          % (receipt["block_count"], receipt["block_size"],
             receipt["grid_rows"], receipt["grid_cols"]))
    return 0


def cmd_verify(args):
    try:
        receipt = load_receipt(args.receipt)
    except (OSError, ValueError) as exc:
        print("error: cannot read receipt: %s" % exc, file=sys.stderr)
        return 3
    intact = receipt_intact(receipt)
    result = verify_image(args.image, receipt, receipt_was_intact=intact, report=True)
    if args.json_out:
        result["receipt_sha256"] = receipt.get("receipt_sha256", "")
        result["image_sha256_receipt"] = receipt.get("image_sha256", "")
        try:
            result_json(result, args.json_out)
        except OSError as exc:
            print("error: cannot write %s: %s" % (args.json_out, exc), file=sys.stderr)
            return 3
        print("result json    : %s" % args.json_out)
    if args.csv_out:
        try:
            result_csv(result, args.csv_out)
        except OSError as exc:
            print("error: cannot write %s: %s" % (args.csv_out, exc), file=sys.stderr)
            return 3
        print("result csv     : %s" % args.csv_out)
    print("verdict        : %s" % result["verdict"])
    if result.get("reason"):
        print("reason         : %s" % result["reason"])
    if result.get("analysis", {}).get("severity"):
        sev = result["analysis"]["severity"]
        print("severity       : %s (score %s) %s"
              % (sev["grade"], sev["score"], sev["explanation"]))
    if result.get("localized"):
        print("blocks matched : %d / %d" % (result["blocks_matched"], result["blocks_total"]))
        print("blocks changed : %d (tamper ratio %.4f)" % (result["blocks_changed"], result["tamper_ratio"]))
        a = result["analysis"]
        if a["bounding_box"]:
            bb = a["bounding_box"]
            print("changed bbox   : x=%d y=%d w=%d h=%d" % (bb["x"], bb["y"], bb["w"], bb["h"]))
        print("regions        : %d connected, largest %d blocks"
              % (len(a["regions"]), a["regions"][0]["blocks"] if a["regions"] else 0))
        rects = merged_rects(result) if args.merge else changed_rects(result)
        for x, y, w, h in rects[:args.max_rects]:
            print("  changed block at x=%d y=%d w=%d h=%d" % (x, y, w, h))
        if len(rects) > args.max_rects:
            print("  ... and %d more" % (len(rects) - args.max_rects))
    if not intact:
        for err in receipt_validation_errors(receipt):
            print("  receipt error: %s" % err)
        return 2
    if result["verdict"] == "RECEIPT_INVALID":
        return 2
    return 0 if result["verdict"] == "VERIFIED" else 1


def cmd_inspect(args):
    """Explain a receipt without needing the image."""
    try:
        receipt = load_receipt(args.receipt)
    except (OSError, ValueError) as exc:
        print("error: cannot read receipt: %s" % exc, file=sys.stderr)
        return 3
    s = receipt_summary(receipt)
    for key in ("tool", "tool_version", "image_sha256", "dimensions", "block_size",
                "block_count", "grid", "merkle_root", "created_utc"):
        print("%-16s %s" % (key + ":", s[key]))
    print("%-16s %s" % ("intact:", s["intact"]))
    problems = validate_receipt(receipt)
    for p in problems:
        print("  shape error: %s" % p)
    for e in s["errors"]:
        print("  integrity error: %s" % e)
    if args.image:
        try:
            m = png_metadata(args.image)
            print("%-16s %dx%d ch%s, %d bytes, %d chunks"
                  % ("image:", m["width"], m["height"], m["channels"],
                     m["file_bytes"], len(m["chunk_types"])))
        except (PngError, OSError) as exc:
            print("image unreadable: %s" % exc, file=sys.stderr)
    return 0 if s["intact"] and not problems else 2


def cmd_proof(args):
    """Emit and self-check a Merkle inclusion proof for one block."""
    try:
        receipt = load_receipt(args.receipt)
    except (OSError, ValueError) as exc:
        print("error: cannot read receipt: %s" % exc, file=sys.stderr)
        return 3
    if not receipt_intact(receipt):
        print("error: receipt is not intact; refusing to certify a proof", file=sys.stderr)
        return 2
    shape_errors = validate_receipt(receipt)
    if shape_errors:
        for err in shape_errors:
            print("  receipt error: %s" % err, file=sys.stderr)
        return 2
    leaves = receipt.get("leaf_digests", [])
    if not 0 <= args.index < len(leaves):
        print("error: index must be in 0..%d" % (len(leaves) - 1), file=sys.stderr)
        return 3
    trail = audit_proof(leaves, args.index, receipt.get("merkle_root"),
                        receipt.get("algorithm"))
    if not trail["valid"]:
        print("error: proof does not match the committed root", file=sys.stderr)
        return 2
    print("leaf index     : %d" % trail["index"])
    print("leaf digest    : %s" % trail["leaf"])
    print("algorithm      : %s" % trail["algorithm"])
    print("root           : %s" % trail["expected_root"])
    print("proof length   : %d" % len(trail["proof"]))
    for step in trail["steps"]:
        if step["sibling_side"] == "promoted":
            print("  level %d: promoted to next level, no sibling" % step["depth"])
        else:
            print("  level %d: sibling on %-5s %s -> %s"
                  % (step["depth"], step["sibling_side"], step["sibling"], step["after"]))
    if args.json_out:
        try:
            atomic_write_text(args.json_out, json.dumps(trail, indent=2) + "\n")
        except OSError as exc:
            print("error: cannot write %s: %s" % (args.json_out, exc), file=sys.stderr)
            return 3
    return 0


def cmd_report(args):
    """Recompute the forensic report from an existing results JSON file."""
    try:
        with open(args.results, "r", encoding="utf-8") as f:
            result = json.load(f)
    except (OSError, ValueError, RecursionError) as exc:
        print("error: cannot read results: %s" % exc, file=sys.stderr)
        return 3
    shape_errors = validate_result_shape(result)
    if shape_errors:
        for err in shape_errors:
            print("  result error: %s" % err, file=sys.stderr)
        return 3
    report = analyze(result, args.factor)
    print(json.dumps(report, indent=2))
    if args.json_out:
        try:
            atomic_write_text(args.json_out, json.dumps(report, indent=2) + "\n")
        except OSError as exc:
            print("error: cannot write %s: %s" % (args.json_out, exc), file=sys.stderr)
            return 3
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="honestangle", description="Cryptographic pixel provenance for ComfyUI outputs")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="create a receipt for an image")
    pi.add_argument("image")
    pi.add_argument("-o", "--out", default="receipt.json")
    pi.add_argument("--block", type=int, default=16)
    pi.add_argument("--note", default="")
    pi.set_defaults(func=cmd_init)

    pv = sub.add_parser("verify", help="verify an image against a receipt")
    pv.add_argument("image")
    pv.add_argument("--receipt", required=True)
    pv.add_argument("--json-out", default=None, help="write the full result and forensic report as JSON")
    pv.add_argument("--csv-out", default=None, help="write the per-block result as deterministic CSV")
    pv.add_argument("--max-rects", type=int, default=20)
    pv.add_argument("--merge", action="store_true", help="merge horizontal runs of changed blocks")
    pv.set_defaults(func=cmd_verify)

    ps = sub.add_parser("inspect", help="summarize and validate a receipt")
    ps.add_argument("--receipt", required=True)
    ps.add_argument("--image", default=None, help="optional image to compare headers with")
    ps.set_defaults(func=cmd_inspect)

    pp = sub.add_parser("proof", help="emit a Merkle inclusion proof for one block")
    pp.add_argument("--receipt", required=True)
    pp.add_argument("--index", type=int, required=True)
    pp.add_argument("--json-out", default=None)
    pp.set_defaults(func=cmd_proof)

    pr = sub.add_parser("report", help="recompute the forensic report from a results file")
    pr.add_argument("results")
    pr.add_argument("--factor", type=int, default=1)
    pr.add_argument("--json-out", default=None)
    pr.set_defaults(func=cmd_report)

    ns = p.parse_args(argv)
    if getattr(ns, "max_rects", 1) < 0:
        p.error("--max-rects must not be negative")
    if getattr(ns, "factor", 1) < 1:
        p.error("--factor must be positive")
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
