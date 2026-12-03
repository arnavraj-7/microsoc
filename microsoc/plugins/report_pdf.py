"""Downloadable PDF incident reports, structured like NIST SP 800-61 (incident handling guide).

    GET /api/reports/{id}.pdf

Sections: 1 Summary, 2 Detection and analysis, 3 Containment, eradication and recovery,
4 Timeline, 5 Post-incident activity. Needs ``fpdf2`` (pip install fpdf2).

The Reports tab links here. Everything in the PDF is read from the store; no LLM is called here
(the summary and reasoning were written earlier by the planner).
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from fpdf import FPDF

from microsoc import plugin_api

router = APIRouter(tags=["reports"])


def clean(text) -> str:
    """The built-in PDF fonts only cover Latin-1, so swap out anything else."""
    text = str(text if text is not None else "-")
    for a, b in {"→": "->", "✓": "OK", "✗": "X", "—": "-", "–": "-", "…": "...", "“": '"', "”": '"', "’": "'"}.items():
        text = text.replace(a, b)
    return text.encode("latin-1", "replace").decode("latin-1")  # any other character becomes ?


class Report(FPDF):
    """Page layout: the header, the footer and the few text styles the report needs."""
    def __init__(self, incident_id: int):
        super().__init__()
        self.incident_id = incident_id
        self.set_auto_page_break(auto=True, margin=15)
        self.add_page()

    def header(self):
        """Top of every page; fpdf2 calls this by itself."""
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(120)
        self.cell(0, 6, f"MicroSOC incident report #{self.incident_id}", align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0)

    def footer(self):
        """Bottom of every page; fpdf2 calls this by itself."""
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120)
        self.cell(0, 6, f"Page {self.page_no()} - simulated actions only", align="C")

    def h1(self, text):
        """Report title."""
        self.set_font("Helvetica", "B", 16)
        self.multi_cell(0, 9, clean(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def h2(self, text):
        """Section heading on a grey-blue bar."""
        self.ln(3)
        self.set_font("Helvetica", "B", 12)
        self.set_fill_color(230, 236, 245)
        self.cell(0, 8, clean(text), fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def para(self, text, size=10, bold=False):
        """A paragraph that wraps over as many lines as it needs."""
        self.set_font("Helvetica", "B" if bold else "", size)
        self.multi_cell(0, 5, clean(text), new_x="LMARGIN", new_y="NEXT")

    def field(self, name, value):
        """One "name: value" line of the summary."""
        self.set_font("Helvetica", "B", 10)
        self.cell(45, 6, clean(name))
        self.set_font("Helvetica", "", 10)
        self.multi_cell(0, 6, clean(value), new_x="LMARGIN", new_y="NEXT")


def mitre_for(store, incident_id: int) -> list[dict]:
    """MITRE techniques, or nothing if the mitre plugin is not installed."""
    try:
        from microsoc.plugins import mitre
    except ImportError:
        return []
    return mitre.incident_techniques(store, incident_id)


def build(store, incident_id: int) -> bytes:
    """Build the whole PDF for one incident. Raises KeyError if it does not exist."""
    inc = store.incident(incident_id)
    if inc is None:
        raise KeyError(incident_id)
    detections = store.detections(incident_id, limit=50)
    actions = store.actions(incident_id)
    trail = store.audit_trail(incident_id)
    # Analyst verdicts on this incident only.
    verdicts = [f for f in store.feedback(limit=500) if f["incident_id"] == incident_id]

    pdf = Report(incident_id)
    pdf.h1(f"Incident #{inc['id']}: {inc['attack_type'].replace('_', ' ')} from {inc['src_ip']}")

    pdf.h2("1. Summary")
    pdf.field("Status", inc["status"].replace("_", " "))
    pdf.field("Severity / risk", f"{inc['severity']} / {inc['risk_score']} of 100")
    pdf.field("First seen", inc["created_at"])
    pdf.field("Last updated", inc["updated_at"])
    pdf.field("Detections", inc["detection_count"])
    techniques = mitre_for(store, incident_id)
    if techniques:
        pdf.field("MITRE ATT&CK", ", ".join(f"{t['id']} {t['name']}" for t in techniques))
    if inc.get("summary"):
        pdf.ln(1)
        pdf.para(inc["summary"])

    pdf.h2("2. Detection and analysis")
    if inc.get("reasoning"):
        pdf.para("Agent reasoning: " + inc["reasoning"])
        pdf.ln(1)
    for d in detections[:15]:  # enough evidence for a report, without filling many pages
        summary = (d.get("explanation") or {}).get("summary") or "; ".join(d.get("evidence") or [])
        pdf.para(f"{d['ts']}  {d['method']} {d['path']}  ({d['source']}, confidence {d['confidence']:.2f})", 9, bold=True)
        pdf.para("Payload: " + (d.get("payload") or "")[:300], 9)
        pdf.para(summary, 9)
        pdf.ln(1)

    pdf.h2("3. Containment, eradication and recovery")
    if not actions:
        pdf.para("No response actions were taken.")
    for a in actions:
        args = ", ".join(f"{k}={v}" for k, v in a["args"].items())
        # One line per action: what ran, with which arguments, the status and who decided.
        line = f"{a['tool']}({args}): {a['status']}"
        if a.get("decided_by"):
            line += f", decided by {a['decided_by']}"
        pdf.para(line, 10, bold=True)
        if a.get("reasoning"):
            pdf.para(a["reasoning"], 9)
        # The verifier's result: was the action really in effect?
        v = a.get("verification")
        if v:
            pdf.para(("Verified: " if v.get("verified") else "NOT verified: ") + str(v.get("check") or v.get("reason")), 9)
        pdf.ln(1)

    pdf.h2("4. Timeline")
    # The audit trail in time order, with the agents' notes.
    for t in trail:
        note = (t.get("details") or {}).get("note")
        pdf.para(f"{t['ts']}  {t['actor']}: {t['event'].replace('_', ' ')}" + (f" - {note}" if note else ""), 8)

    pdf.h2("5. Post-incident activity")
    if verdicts:
        for f in verdicts:
            pdf.para(f"Analyst {f['analyst']} marked this incident as {f['verdict'].replace('_', ' ')}. {f.get('note') or ''}")
    else:
        pdf.para("No analyst verdict yet. Mark the incident as a true or false positive in the dashboard so "
                 "MicroSOC can tune its rules.")
    pdf.para("Lessons learned: review whether the detection rules and the response playbook handled this "
             "incident well, and whether any false positive needs a rule exception.")
    return bytes(pdf.output())


# The PDF opens in the browser (inline) under a file name that names the incident.
@router.get("/reports/{incident_id}.pdf")
def report(incident_id: int, request: Request):
    try:
        data = build(plugin_api.store(request), incident_id)
    except KeyError:
        raise HTTPException(404, "incident not found") from None
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="microsoc-incident-{incident_id}.pdf"'})
