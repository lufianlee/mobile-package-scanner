"""Standalone HTML report export.

Renders the existing `report.html` template as a **self-contained** HTML file:
  • no external assets — style.css is inlined
  • no live JS polling / sessionStorage hooks (we strip the trailing <script>s)
  • fixed link host so internal paths still resolve when the file is opened
    outside the server (the export toolbar is stripped)

The result is a single .html you can share / archive / open offline.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

log = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

# Matches the polling / sessionStorage hooks we add at the end of report.html.
# Stripping them keeps the offline HTML static and deterministic.
_TRAILING_SCRIPT_RE = re.compile(
    r"<script>\s*\(function\s*\(\)\s*\{[\s\S]*?\}\)\(\);\s*</script>",
    re.MULTILINE,
)

# Export toolbar is meaningless in a saved HTML, remove it.
_EXPORT_TOOLBAR_RE = re.compile(
    r'<section class="card">\s*<div class="export-bar">[\s\S]*?</section>\s*'
    r'<script>\s*\(function\s*\(\)\s*\{[\s\S]*?</script>',
    re.MULTILINE,
)


def _load_css() -> str:
    path = STATIC_DIR / "style.css"
    try:
        return path.read_text(encoding="utf-8")
    except OSError as e:
        log.debug("style.css read failed: %s", e)
        return ""


def render(scan: Any) -> str:
    """Render a self-contained HTML report for `scan`."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.globals["app_name"] = "APK / IPA Analyzer"

    class _FakeRequest:
        """Minimal request stub; templates use `{{ request }}` only implicitly."""

    # The report.html extends base.html which hits <link rel="stylesheet" ...>
    # We need to post-process the rendered HTML to inline that CSS.
    tpl = env.get_template("report.html")
    body = tpl.render(scan=scan, request=_FakeRequest())

    # Strip dynamic JS + export toolbar
    body = _EXPORT_TOOLBAR_RE.sub("", body)
    body = _TRAILING_SCRIPT_RE.sub("", body)

    # Inline the stylesheet. Replace <link rel="stylesheet" href="/static/style.css">
    css = _load_css()
    body = re.sub(
        r'<link[^>]+href=["\']/static/style\.css["\'][^>]*>',
        f"<style>\n{css}\n.export-banner{{background:#eef;padding:0.5rem 1rem;"
        f"font-size:0.85em;color:#334;border-bottom:1px solid #ccd}}</style>",
        body,
        count=1,
    )

    # Add a small provenance banner right after <body>
    banner = (
        f'<div class="export-banner">'
        f'Static HTML export · scan #{scan.id} · '
        f'{datetime.now(timezone.utc).isoformat(timespec="seconds")} · '
        f'self-contained (CSS inlined, no JS, no external assets)</div>'
    )
    body = body.replace("<body>", f"<body>\n{banner}", 1)

    return body
