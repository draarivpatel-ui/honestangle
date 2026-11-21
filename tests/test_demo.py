"""DOM and compliance tests for the HonestAngle proof viewer.

The viewer's JavaScript is evaluated inside Node with a small fake document and
canvas. The Python unittest runner shells out to a Node harness, so the whole
suite still runs with one ``python -m unittest discover -s tests`` command.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "index.html")
HARNESS = os.path.join(ROOT, "tests", "demo_dom_harness.js")


def run_node(script, *args):
    res = subprocess.run(["node", "-e", script, *args], cwd=ROOT,
                         capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError("node failed: %s\n%s" % (res.stdout, res.stderr))
    return json.loads(res.stdout) if res.stdout.strip() else None


class TestViewerDom(unittest.TestCase):
    def test_harness_suite(self):
        res = subprocess.run(["node", HARNESS], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        lines = [l for l in res.stdout.strip().splitlines() if l]
        data = json.loads(lines[-1])
        self.assertEqual(data["failed"], 0, json.dumps(data, indent=2))
        self.assertGreaterEqual(data["passed"], 20)
        self.results = data

    def test_html_structure(self):
        html = Path(DEMO).read_text(encoding="utf-8")
        for token in ('id="drop"', 'id="sample"', 'id="f-orig"', 'id="f-check"',
                      'id="f-json"', 'id="c-map"', 'id="heat-cols"', 'id="heat-rows"',
                      'id="regions-body"', 'id="findings"', 'role="status"',
                      'aria-live="polite"', 'id="keys"', 'id="download-csv"',
                      'HonestAngleViewer'):
            self.assertIn(token, html, token)
        self.assertIn('@media (max-width: 640px)', html)

    def test_html_security_baseline(self):
        html = Path(DEMO).read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        self.assertNotIn("scroll-behavior", html)

    def test_no_forbidden_characters_or_disclosures(self):
        files = []
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules")]
            for n in names:
                if n.endswith((".md", ".html", ".py", ".js", ".json", ".txt", ".srt")):
                    files.append(os.path.join(base, n))
        self.assertGreater(len(files), 5)
        for p in files:
            text = Path(p).read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(chr(0x2014), text, p)
            self.assertNotIn(chr(0x2013), text, p)
            lowered = text.lower()
            banned = ["cl" + "aude", "anthr" + "opic", "open" + "ai",
                      "chat" + "gpt", "co" + "pilot", "gem" + "ini", "lla" + "ma"]
            for phrase in banned:
                self.assertNotIn(phrase, lowered, p)

    def test_cli_json_matches_viewer_contract(self):
        """A results JSON from the CLI passes the viewer's strict validator."""
        with tempfile.TemporaryDirectory() as d:
            sys.path.insert(0, ROOT)
            from honestangle.scene import write_scene, edit_region
            from honestangle.pngio import read_png, write_png_file
            from honestangle.receipt import create_receipt, write_receipt
            orig = os.path.join(d, "o.png")
            write_scene(orig, 64, 48)
            r = create_receipt(orig, block_size=16)
            rp = os.path.join(d, "r.json")
            write_receipt(r, rp)
            _, _, _, px = read_png(orig)
            edited = os.path.join(d, "e.png")
            write_png_file(edited, 64, 48, 3, edit_region(px, 64, 48, 3, 20, 20, 8, 8))
            out = os.path.join(d, "results.json")
            res = subprocess.run([sys.executable, "-m", "honestangle.cli", "verify", edited,
                                  "--receipt", rp, "--json-out", out], cwd=ROOT,
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            payload = json.loads(Path(out).read_text(encoding="utf-8"))
            with open(os.path.join(d, "input.json"), "w") as f:
                json.dump(payload, f)
            script = (
                "const fs=require('fs');const p=process.argv[1];"
                "const src=fs.readFileSync('demo/index.html','utf8');"
                "const m=src.match(/<script>([\\s\\S]*)<\\/script>/);"
                "const D=require('./tests/demo_dom_harness.js');"
                "const ctx=D.createContext();require('vm').runInNewContext(m[1],ctx);"
                "const r=JSON.parse(fs.readFileSync(p,'utf8'));"
                "const v=ctx.window.HonestAngleViewer;"
                "v.validateResult(r);const rep=v.buildReport(r);"
                "console.log(JSON.stringify({grade:rep.grade,regions:rep.regions.length,changed:rep.changed}));"
            )
            got = run_node(script, os.path.join(d, "input.json"))
            self.assertEqual(got["grade"], "LOCAL")
            self.assertEqual(got["regions"], 1)
            self.assertEqual(got["changed"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
