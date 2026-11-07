"""Branding for the generated HTML pages.

The animated "R" that the dashboard uses lives next to the tool as
``royal_R_3d_loop.gif``.  It is inlined as a ``data:`` URI so every report is a
single file that still shows the animation when it is copied, e-mailed or opened
somewhere else.  If the file is missing the pages simply render without it.
"""

from __future__ import annotations

import base64
import os
import sys
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
#: ``SWEETSPOT_HOME`` is set by ``sweetspot.py``: next to the EXE when frozen,
#: the project root when run from source.
ROOT = os.environ.get("SWEETSPOT_HOME") or os.path.dirname(HERE)
BUNDLE = getattr(sys, "_MEIPASS", "")

GIF_NAME = "royal_R_3d_loop.gif"
CANDIDATES = (
    os.path.join(ROOT, GIF_NAME),
    os.path.join(ROOT, "assets", GIF_NAME),
    os.path.join(HERE, GIF_NAME),
    os.path.join(BUNDLE, GIF_NAME) if BUNDLE else "",
)

_cache: Optional[str] = None


def gif_path() -> Optional[str]:
    """The branding GIF, if it is installed next to the tool."""
    for path in CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def gif_data_uri() -> str:
    """``data:image/gif;base64,...`` for the branding GIF, or ``""``."""
    global _cache
    if _cache is None:
        path = gif_path()
        uri = ""
        if path:
            try:
                with open(path, "rb") as handle:
                    uri = "data:image/gif;base64," + base64.b64encode(handle.read()).decode("ascii")
            except OSError:
                uri = ""
        _cache = uri
    return _cache


def gif_img(alt: str = "Royal R", size: int = 64) -> str:
    """The ``<img>`` tag for the header, or ``""`` when there is no GIF."""
    uri = gif_data_uri()
    if not uri:
        return ""
    return (
        f'<img class="brand-gif" src="{uri}" alt="{alt}" '
        f'width="{int(size)}" height="{int(size)}">'
    )


def reset_cache() -> None:
    """Forget the cached bytes (used by the self-test)."""
    global _cache
    _cache = None
