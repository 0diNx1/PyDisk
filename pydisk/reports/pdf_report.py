"""PDF report writer (reportlab). Mirrors the HTML structure in a compact, printable form."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..utils.formatting import human_size


def _tbl(rows: list[list], widths=None, head=True) -> Table:
    st = getSampleStyleSheet()["BodyText"]
    st.fontSize = 7; st.leading = 8.5
    data = [[Paragraph(escape(str(c if c is not None else "")), st) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if head else 0)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef5")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def write(rep: dict, out: Path, case_id: str) -> list[Path]:
    p = out / f"report_{case_id}.pdf"
    doc = SimpleDocTemplate(str(p), pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm, bottomMargin=12 * mm, title=f"PyDisk report {case_id}")
    ss = getSampleStyleSheet()
    H1, H2, B = ss["Heading1"], ss["Heading2"], ss["BodyText"]
    S = []
    c = rep["case"]
    S += [Paragraph(f"PyDisk Forensics - Investigation Report: {escape(case_id)}", H1),
          Paragraph(f"Examiner: {escape(str(c['investigator']))} &nbsp; Generated: {rep['generated_utc']} &nbsp; Tool version: {rep['tool']['version']}", B),
          Paragraph("Findings are classified as confirmed observations, suspicious indicators, analytical interpretations or unverified hypotheses. "
                    "No finding is proof of compromise on its own.", B), Spacer(1, 4)]
    S.append(Paragraph(f"Chain-of-custody hash chain: {'VALID' if rep['custody_chain_valid'] else 'BROKEN at entry ' + str(rep['custody_chain_first_invalid'])}", B))
    for ev in rep["evidence"]:
        S += [PageBreak(), Paragraph(f"Evidence {escape(ev['id'])}", H1),
              _tbl([["Image", ev["path"]], ["Format", ev["format"]], ["Size (container/media)", f"{human_size(ev['size_bytes'])} / {human_size(ev['media_size_bytes'])}"],
                    ["Description", ev["description"]], ["Acquisition date", ev["acquisition_date"]], ["Examination date", ev["examination_date"]],
                    ["Verification status", ev["verification_status"]]], [50 * mm, 200 * mm], head=False), Spacer(1, 4),
              Paragraph("Evidence integrity", H2),
              _tbl([["Phase", "Scope", "Algorithm", "Value", "Matches initial"]] + [[h["phase"], h["scope"], h["algorithm"], h["value"], h["matches_initial"]] for h in ev["hashes_initial"] + ev["hashes_final"]],
                   [20 * mm, 22 * mm, 22 * mm, 150 * mm, 30 * mm]),
              Paragraph("Disk analysis", H2),
              _tbl([["#", "Scheme", "Start", "End", "Size", "Type", "Filesystem"]] + [[x["idx"], x["scheme"], x["start_sector"], x["end_sector"], human_size(x["size_bytes"]), x["type_desc"], x["filesystem"]] for x in ev["partitions"]])]
        for title, key in (("Confirmed observations", "confirmed_observation"), ("Suspicious indicators", "suspicious_indicator"), ("Analytical interpretations", "analytical_interpretation"), ("Unverified hypotheses", "unverified_hypothesis")):
            fl = ev["findings_by_class"][key]
            S.append(Paragraph(title, H2))
            if key == "confirmed_observation":
                S += [Paragraph("- " + escape(o), B) for o in ev["observations"]]
            if fl:
                S.append(_tbl([["ID", "Confidence", "Rule", "Artifact", "Time (UTC)", "Explanation"]] + [[f["finding_id"], f["confidence"], f"{f['rule']}: {f['title']}", f["artifact_path"], f["timestamp_utc"], f["explanation"]] for f in fl],
                              [24 * mm, 18 * mm, 35 * mm, 60 * mm, 32 * mm, 100 * mm]))
            elif key != "confirmed_observation":
                S.append(Paragraph("None recorded.", B))
        S += [Paragraph(f"Deleted entries ({len(ev['deleted'])} shown)", H2),
              _tbl([["Path", "Inode", "Size", "mtime", "Recoverability"]] + [[d["path"], d["inode"], d["size"], d["mtime"], d["recoverability"]] for d in ev["deleted"][:150]], [110 * mm, 18 * mm, 18 * mm, 50 * mm, 55 * mm]),
              Paragraph("Recovered files", H2),
              _tbl([["Method", "Original path", "Status", "Size", "SHA-256"]] + [[r["method"], r["original_path"], r["status"], r["size"], r["sha256"]] for r in ev["recovered"][:150]], [25 * mm, 80 * mm, 28 * mm, 18 * mm, 100 * mm]),
              Paragraph(f"YARA matches ({len(ev['yara'])}) / IOC matches ({len(ev['ioc'])})", H2),
              _tbl([["Rule", "Source", "Path", "Offset"]] + [[y["rule"], y["source"], y["path"], y["byte_offset"]] for y in ev["yara"][:100]], [50 * mm, 30 * mm, 120 * mm, 30 * mm]),
              _tbl([["Type", "Value", "Location", "Path"]] + [[i["ioc_type"], i["ioc_value"], i["location"], i["path"]] for i in ev["ioc"][:100]], [25 * mm, 70 * mm, 40 * mm, 100 * mm]),
              Paragraph(f"Timeline (first {len(ev['timeline'])} of {ev['timeline_counts']['total']}; {ev['timeline_counts']['unknown_utc']} events have no UTC value)", H2),
              _tbl([["Time (UTC)", "Original", "TZ basis", "Origin", "MACB", "Type", "Description"]] + [[t["ts_utc"], t["ts_original"], (t["tz_basis"] or "")[:28], t["ts_origin"], t["macb"], t["event_type"], t["description"]] for t in ev["timeline"][:300]],
                   [34 * mm, 34 * mm, 30 * mm, 28 * mm, 10 * mm, 30 * mm, 90 * mm])]
    S += [PageBreak(), Paragraph("Technical details", H1), _tbl([["Tool", "Version"]] + [[k, v] for k, v in rep["tool_versions"].items()], [60 * mm, 190 * mm]),
          Paragraph("Ruleset versions: " + (", ".join(rep["ruleset_versions"]) or "n/a"), B), Paragraph("Errors", H2)]
    S += [Paragraph(escape(f"[{e['status']}] {e['operation']}: {e['message']}"), B) for e in rep["errors"]] or [Paragraph("No errors recorded.", B)]
    S.append(Paragraph("Limitations", H2))
    S += [Paragraph("- " + escape(t), B) for t in rep["limitations"]]
    S += [Paragraph("Exported artifact hashes", H2), _tbl([["Path", "SHA-256", "Status"]] + [[a["path"], a["sha256"], a["status"]] for a in rep["exported_artifacts"][:200]], [110 * mm, 110 * mm, 30 * mm])]
    doc.build(S)
    return [p]
