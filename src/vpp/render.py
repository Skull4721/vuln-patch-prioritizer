"""Jinja2 environment shared by the web dashboard and the static HTML report."""

from __future__ import annotations

import datetime as dt
import math
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .analysis import Report
from .export import patch_title
from .models import Priority

__all__ = ["STATIC_DIR", "TEMPLATE_DIR", "make_env", "render_report_html"]

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _pct(value: float | None) -> str:
    if value is None:
        return "–"
    pct = value * 100
    if pct >= 99.95:
        # Truncate rather than round so 0.99999 reads 99.99%, not a certain-sounding 100.00%.
        return f"{math.floor(pct * 100) / 100:.2f}%"
    if pct < 1:
        return f"{pct:.2f}%"
    return f"{pct:.1f}%"


def _days_until(day: dt.date, today: dt.date) -> str:
    delta = (day - today).days
    if delta == 0:
        return "due today"
    if delta < 0:
        return f"{-delta} days overdue"
    return f"in {delta} day{'s' if delta != 1 else ''}"


def make_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pct"] = _pct
    env.globals["days_until"] = _days_until
    env.globals["patch_title"] = patch_title
    env.globals["Priority"] = Priority
    return env


def render_report_html(report: Report) -> str:
    """A single self-contained HTML file (CSS inlined) for ``vpp scan --out``."""
    env = make_env()
    css = (STATIC_DIR / "style.css").read_text(encoding="utf-8")
    return env.get_template("report.html").render(r=report, css=css, static=True)
