"""Social preview card checks for the HonestAngle entry page and workbench.

Both pages advertise one committed 1200 x 630 PNG through OpenGraph and Twitter
tags, so a shared link shows the same preview card on every network.
"""
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREVIEW = ROOT / "preview.png"
IMAGE = "https://aariv.xyz/honestangle/preview.png"
PAGES = (ROOT / "index.html", ROOT / "demo" / "index.html")
TAG = re.compile(r"<meta\s[^>]*>", re.I)
ATTR = re.compile(r"([a-z:-]+)=\"([^\"]*)\"", re.I)


def tag_content(html, key):
    """Return the content of the first tag whose property or name is ``key``."""
    for tag in TAG.finditer(html):
        attrs = {name.lower(): value for name, value in ATTR.findall(tag.group(0))}
        if attrs.get("property") == key or attrs.get("name") == key:
            return attrs.get("content")
    return None


class SocialCardTests(unittest.TestCase):
    def test_both_pages_point_at_the_committed_preview(self):
        for page in PAGES:
            html = page.read_text(encoding="utf-8")
            label = page.relative_to(ROOT).as_posix()
            self.assertEqual(tag_content(html, "og:image"), IMAGE, label)
            self.assertEqual(tag_content(html, "twitter:image"), IMAGE, label)
            self.assertEqual(tag_content(html, "twitter:card"), "summary_large_image", label)
            self.assertEqual(tag_content(html, "og:image:width"), "1200", label)
            self.assertEqual(tag_content(html, "og:image:height"), "630", label)
        # Pages publishes the repository root, so the URL path must equal the committed file path.
        self.assertEqual(IMAGE, "https://aariv.xyz/honestangle/" + PREVIEW.name)

    def test_committed_preview_is_a_complete_1200_by_630_png(self):
        self.assertTrue(PREVIEW.is_file(), "preview.png is missing from the repository root")
        data = PREVIEW.read_bytes()
        self.assertGreater(len(data), 1000, "preview image is present and not a stub")
        self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n", "png signature")
        self.assertEqual(data[12:16], b"IHDR", "first chunk is IHDR")
        width, height = struct.unpack(">II", data[16:24])
        self.assertEqual((width, height), (1200, 630))
        self.assertEqual(data[-8:-4], b"IEND", "png is complete")


if __name__ == "__main__":
    unittest.main()
