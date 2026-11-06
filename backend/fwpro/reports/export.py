"""Report exports: JSON, CSV and PDF (spec §58)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

FILTER_LABEL = {"ip": "IP", "mac": "MAC", "user": "Usuario", "vlan_id": "VLAN", "wan": "WAN", "application": "Aplicación",
                "domain": "Dominio", "category": "Categoría", "threat": "Amenaza"}


def to_json(report: dict) -> bytes:
    return json.dumps(report, ensure_ascii=False, indent=2, default=str).encode()


def _cell(v) -> str:  # noqa: ANN001
    if v is None:
        return ""
    s = str(v)
    # CSV/formula injection: signatures, file names and domains come from the network
    if s and s[0] in "=+-@\t\r" and not _is_number(s):
        s = "'" + s
    return s


def _is_number(s: str) -> bool:
    try:
        float(s)
        return True
    except ValueError:
        return False


def to_csv(report: dict, section: str | None = None) -> bytes:
    """One block per section (title row, header, rows, blank line). With `section`, only that
    table, without the title row, for direct import into a spreadsheet."""
    buf = io.StringIO()
    w = csv.writer(buf)
    for s in report["sections"]:
        if section and s["id"] != section:
            continue
        if not section:
            w.writerow([f"## {s['title']}"])
        if not s["available"]:
            w.writerow(["no disponible", s["reason"]])
        else:
            w.writerow([c["label"] for c in s["columns"]])
            for r in s["rows"]:
                w.writerow([_cell(r.get(c["key"])) for c in s["columns"]])
        if not section:
            w.writerow([])
    return ("﻿" + buf.getvalue()).encode()  # BOM: Excel opens UTF-8 correctly


# ---------------------------------------------------------------------------- PDF

INK = colors.HexColor("#1b2433")
MUTED = colors.HexColor("#5b6b80")
GRID = colors.HexColor("#d5dbe3")
HEAD = colors.HexColor("#eef2f7")
BAR = colors.HexColor("#3987e5")  # dashboard series 1
SEVERITY_ES = {"info": "info", "warning": "advertencia", "high": "alta", "critical": "crítica"}


def _col_widths(cols: list[dict], rows: list[dict], width: float) -> list[float]:
    """Proportional to the typical content length, so names and descriptions get the room."""
    weights = []
    for c in cols:
        sample = [len(_fmt(r.get(c["key"]), c["type"])) for r in rows[:60]]
        typical = sorted(sample)[len(sample) * 3 // 4] if sample else 0
        weights.append(min(40, max(6, max(len(w) for w in c["label"].split()) * 1.2 + 1, typical + 1)))
    total = sum(weights)
    return [width * w / total for w in weights]


def _fmt(v, type_: str) -> str:  # noqa: ANN001
    if v is None:
        return "—"
    if type_ == "number" and isinstance(v, int):
        return f"{v:,}".replace(",", ".")
    if type_ == "number" and isinstance(v, float):  # Spanish: 1.234,5
        return f"{v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".").rstrip("0").rstrip(",")
    if type_ == "severity":
        return SEVERITY_ES.get(str(v), str(v))
    if type_ == "hash":
        return f"{v[:16]}…" if len(str(v)) > 16 else str(v)
    if type_ == "datetime":
        try:
            return datetime.fromisoformat(str(v)).strftime("%d/%m/%Y %H:%M")
        except ValueError:
            return str(v)
    return str(v)


def _bar_chart(section: dict, width: float) -> Drawing | None:
    """Horizontal bars, one series, value labels at the bar end (top 10)."""
    ch = section.get("chart")
    if not ch:
        return None
    data = [(str(r.get(ch["label"]) or "—"), r.get(ch["value"])) for r in section["rows"]]
    data = [(l, float(v)) for l, v in data if isinstance(v, (int, float)) and v > 0][:10]
    if len(data) < 2:
        return None
    label_w, row_h, value_w = 150, 14, 60
    h = row_h * len(data) + 18
    d = Drawing(width, h)
    names = {c["key"]: c["label"] for c in section["columns"]}
    d.add(String(0, h - 9, f"{names.get(ch['value'], ch['value'])} por {names.get(ch['label'], ch['label']).lower()} (top {len(data)})",
                 fontName="Helvetica-Bold", fontSize=8, fillColor=INK))
    h -= 14
    vmax = max(v for _, v in data)
    span = width - label_w - value_w
    for i, (label, v) in enumerate(data):
        y = h - (i + 1) * row_h
        d.add(String(label_w - 6, y + 3, label if len(label) <= 28 else label[:27] + "…", fontName="Helvetica", fontSize=7.5, fillColor=INK, textAnchor="end"))
        w = max(1.5, span * v / vmax)
        d.add(Rect(label_w, y + 1.5, w, row_h - 4, fillColor=BAR, strokeColor=None, rx=1.5, ry=1.5))
        col = next((c for c in section["columns"] if c["key"] == ch["value"]), {"type": "number"})
        d.add(String(label_w + w + 4, y + 3, _fmt(v if v != int(v) else int(v), col["type"]), fontName="Helvetica",
                     fontSize=7.5, fillColor=MUTED))
    return d


def to_pdf(report: dict) -> bytes:
    buf = io.BytesIO()
    page = landscape(A4)
    doc = SimpleDocTemplate(buf, pagesize=page, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                            title=report["name"], author="Sistema PRO")
    st = getSampleStyleSheet()
    h1, h2, body, small = st["Title"], st["Heading2"], st["BodyText"], st["BodyText"].clone("small", fontSize=7.5, leading=9)
    h1.alignment = 0
    for s in (h1, h2, body):
        s.textColor = INK
    cell = small.clone("cell", textColor=INK)
    head = small.clone("head", textColor=INK, fontName="Helvetica-Bold")
    p = report["period"]
    fmt_d = lambda s: datetime.fromisoformat(s).strftime("%d/%m/%Y %H:%M")  # noqa: E731
    story = [
        Paragraph(escape(report["name"]), h1),
        Paragraph(f"Periodo: {fmt_d(p['from'])} — {fmt_d(p['to'])} (UTC) · generado {fmt_d(report['generated_at'])} (UTC)", body),
    ]
    if report.get("filter"):
        story.append(Paragraph("Filtro: " + escape(" · ".join(f"{FILTER_LABEL.get(k, k)} = {v}" for k, v in report["filter"].items())), body))
    if report.get("truncated"):
        story.append(Paragraph("<b>Atención:</b> el periodo supera el máximo de eventos procesados; los totales son parciales.", body))
    story.append(Spacer(1, 6))
    width = page[0] - 28 * mm
    for s in report["sections"]:
        story.append(Paragraph(escape(s["title"]), h2))
        if not s["available"]:
            story.append(Paragraph(f"<i>No disponible: {escape(s['reason'] or '')}</i>", body))
            continue
        if s.get("note"):
            story.append(Paragraph(f"<font color='#5b6b80'>{escape(s['note'])}</font>", small))
        if not s["rows"]:
            story.append(Paragraph("<i>Sin datos en el periodo.</i>", body))
            continue
        if (chart := _bar_chart(s, width)) is not None:
            story += [chart, Spacer(1, 4)]
        cols = s["columns"]
        rows = s["rows"][:300]
        data = [[Paragraph(escape(c["label"]), head) for c in cols]]
        data += [[Paragraph(escape(_fmt(r.get(c["key"]), c["type"])), cell) for c in cols] for r in rows]
        t = Table(data, repeatRows=1, hAlign="LEFT", colWidths=_col_widths(cols, rows, width))
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEAD), ("LINEBELOW", (0, 0), (-1, 0), 0.6, GRID),
            ("LINEBELOW", (0, 1), (-1, -1), 0.25, GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        story.append(t)
        if len(s["rows"]) > 300:
            story.append(Paragraph(f"… {len(s['rows']) - 300} filas más en la exportación CSV/JSON.", small))
        story.append(Spacer(1, 8))

    def footer(canvas, d):  # noqa: ANN001
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(14 * mm, 8 * mm, f"Sistema PRO · {report['name']}")
        canvas.drawRightString(page[0] - 14 * mm, 8 * mm, f"Página {d.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


EXPORTERS = {"json": ("application/json", to_json), "csv": ("text/csv; charset=utf-8", to_csv), "pdf": ("application/pdf", to_pdf)}
