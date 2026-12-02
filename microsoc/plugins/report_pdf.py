"""Downloadable PDF incident reports, structured like NIST SP 800-61 (incident handling guide).

Sections: 1 Summary, 2 Detection and analysis, 3 Containment, eradication and recovery,
4 Timeline, 5 Post-incident activity. Needs ``fpdf2`` (pip install fpdf2).
"""

from __future__ import annotations

from fpdf import FPDF


def clean(text) -> str:
    """The built-in PDF fonts only cover Latin-1, so swap out anything else."""
    text = str(text if text is not None else "-")
    for a, b in {"→": "->", "✓": "OK", "✗": "X", "—": "-", "–": "-", "…": "...", "“": '"', "”": '"', "’": "'"}.items():
        text = text.replace(a, b)
    return text.encode("latin-1", "replace").decode("latin-1")


class Report(FPDF):
    def __init__(self, incident_id: int):
        super().__init__()
        self.incident_id = incident_id
        self.set_auto_page_break(auto=True, margin=15)
        self.add_page()

    def header(self):
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(120)
        self.cell(0, 6, f"MicroSOC incident report #{self.incident_id}", align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120)
        self.cell(0, 6, f"Page {self.page_no()} - simulated actions only", align="C")

    def h1(self, text):
        self.set_font("Helvetica", "B", 16)
        self.multi_cell(0, 9, clean(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def h2(self, text):
        self.ln(3)
        self.set_font("Helvetica", "B", 12)
        self.set_fill_color(230, 236, 245)
        self.cell(0, 8, clean(text), fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def para(self, text, size=10, bold=False):
        self.set_font("Helvetica", "B" if bold else "", size)
        self.multi_cell(0, 5, clean(text), new_x="LMARGIN", new_y="NEXT")

    def field(self, name, value):
        self.set_font("Helvetica", "B", 10)
        self.cell(45, 6, clean(name))
        self.set_font("Helvetica", "", 10)
        self.multi_cell(0, 6, clean(value), new_x="LMARGIN", new_y="NEXT")
