"""Smoke test for OpenThai2.1-OCR-Text (ONNX, CPU only).

Renders a Thai invoice-like page with PIL, then reads it back with the
official runtime and prints recognised lines plus a rough timer.

Usage:
    python tools/openthai/ocr_demo.py [image_path]
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
MODEL_DIR = HERE / "ocr-text"

LINES = [
    ("บริษัท ไอแอพพ์เทคโนโลยี จำกัด", 34),
    ("ใบแจ้งหนี้ / INVOICE", 28),
    ("เลขที่: INV-2569-0042", 24),
    ("วันที่: 21 พฤศจิกายน 2569", 24),
    ("รายการ                     จำนวน      ราคา", 22),
    ("ค่าบริการตรวจสอบความปลอดภัย  1        12,500.00", 22),
    ("ค่าติดตั้งระบบ WAF           1         8,900.00", 22),
    ("รวมทั้งสิ้น                             21,400.00", 22),
    ("หมายเหตุ: ชำระภายใน 15 วัน", 20),
]


def find_font(size: int) -> ImageFont.FreeTypeFont:
    for name in ("tahoma.ttf", "leelawui.ttf", "segoeui.ttf"):
        for root in (Path("C:/Windows/Fonts"),):
            p = root / name
            if p.exists():
                return ImageFont.truetype(str(p), size)
    return ImageFont.load_default()


def render(path: Path) -> None:
    img = Image.new("RGB", (900, 620), "white")
    d = ImageDraw.Draw(img)
    y = 50
    for text, size in LINES:
        d.text((60, y), text, font=find_font(size), fill="black")
        y += int(size * 1.9)
    img.save(path)


def main() -> int:
    sys.path.insert(0, str(MODEL_DIR))
    from runtime.line_engine import LineOCR  # noqa: E402

    img_path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "_sample.png"
    if not img_path.exists():
        render(img_path)
        print(f"[render] {img_path}")

    t0 = time.perf_counter()
    ocr = LineOCR(str(MODEL_DIR), threads=4)
    t_load = time.perf_counter() - t0

    t1 = time.perf_counter()
    res = ocr.read(str(img_path))
    t_read = time.perf_counter() - t1

    print(
        f"[load] {t_load:.2f}s   [read] {t_read:.2f}s   rotation={res.get('rotation')}"
    )
    print("--- text ---")
    print(res["text"])
    print("--- lines ---")
    for ln in res["lines"]:
        print(f"  {ln['confidence']:.3f}  {ln['text']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
