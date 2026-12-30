"""HTML on stdin, PDF on stdout. Runs as its own process (see reports.render).

Laying out a page takes seconds of CPU and a lot of memory: in a child process it
cannot stall the API, and the memory goes back afterwards. The text in a report
comes from attackers, so nothing but our own font files may be loaded.
"""

import os
import sys
from pathlib import Path

FONTS = (Path(__file__).parent / "static" / "fonts").resolve()


def font_path(url: str) -> Path:
    path = (FONTS / url.removeprefix("font:")).resolve()
    if not url.startswith("font:") or path.parent != FONTS or path.suffix != ".ttf":
        raise ValueError("Only the bundled fonts may be loaded")
    return path


def name_every_glyph(_document, pdf) -> None:
    """Keep the text of the PDF readable for search and copy.

    The layout engine splits the vowel in "คำ" into two shapes and leaves the first
    without a letter ("<01b9> <>"). Readers then lose their place in the table and show
    wrong letters everywhere. U+0E4D is the letter that shape draws.
    """
    for item in pdf.objects:
        lines = getattr(item, "stream", None)
        if lines and b"begincmap" in lines:
            lines[:] = [x[:-2] + b"<0e4d>" if isinstance(x, bytes) and x.endswith(b" <>") else x for x in lines]


def main() -> None:
    if hasattr(os, "nice"):
        os.nice(15)
    from weasyprint import HTML
    from weasyprint.urls import URLFetcher, URLFetcherResponse

    class FontsOnly(URLFetcher):
        def fetch(self, url, headers=None):
            return URLFetcherResponse(url, font_path(url).read_bytes(), {"Content-Type": "font/ttf"})

    html = sys.stdin.buffer.read().decode("utf-8")
    sys.stdout.buffer.write(HTML(string=html, url_fetcher=FontsOnly()).write_pdf(finisher=name_every_glyph))


if __name__ == "__main__":
    main()
