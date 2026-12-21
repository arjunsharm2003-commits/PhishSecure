# ruff: noqa: E501  (long lines here are report text and table rows; splitting them hurts readability)
"""Build the B.Tech major project report (.docx and .pdf) for PhishSecure.

Run from the project folder:   python report/build_report.py
Options:                       --no-pdf    only write the .docx files (skip Word)

What it does
1. Reads the real numbers: ml/results/*.json|csv, a fresh `python -m pytest` run.
2. Builds THREE .docx files from the same content (university rule: N + 1 copies):
     report/PhishSecure_Report_University.docx     both students (plural "We ...")
     report/PhishSecure_Report_Arjun_Sharma.docx   only Arjun   (singular "I ...")
     report/PhishSecure_Report_Varishtha_Joshi.docx only Varishtha
   Only the cover, declaration, certificate and acknowledgement differ.
3. Asks Microsoft Word (report/export_pdf.ps1) to update every field (table of
   contents, lists of figures/tables, page numbers) and save a PDF next to each .docx.

Formatting follows the JECRC rules page (A4; margins 1" / 1" / 1.5" left / 1" right;
1.5 line spacing; Times New Roman 12 justified; chapter titles TNR 18 bold centred on a
new page; captions Garamond 10 bold centred; Roman page numbers before Chapter 1).
The report text itself is in report/report_content.py.
"""

import csv
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import (
    WD_ALIGN_PARAGRAPH,
    WD_BREAK,
    WD_TAB_ALIGNMENT,
    WD_TAB_LEADER,
)
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Emu, Inches, Mm, Pt, RGBColor

REPORT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = REPORT_DIR.parent
sys.path.insert(0, str(REPORT_DIR))

import test_cases  # noqa: E402,F401  (first: sets a temp data folder and no keys before the engine loads)

# isort: split
import report_content  # noqa: E402  (the chapters, written as calls on the Report class)

SAMPLE_DOCX = REPORT_DIR / "format" / "JU_Sample_Major_Project_Report.docx"
LOGO_FILE = REPORT_DIR / "figures" / "jecrc_logo.png"  # extracted from the sample
LOGO_SIZE = (Emu(2330969), Emu(906780))  # exactly as in the sample: about 2.55" x 0.99"

TITLE = (
    "PhishSecure: A Multi-Layer Phishing and Malware Protection System with "
    "Bilingual Explanations for Indian Users"
)
SESSION = "2026-27"
GUIDE_NAME = "[FILL: guide name]"
GUIDE_DESIGNATION = "[FILL: guide designation]"
STUDENTS = {
    "arjun": ("Arjun Sharma", "[FILL: Arjun registration number]"),
    "varishtha": ("Varishtha Joshi", "[FILL: Varishtha registration number]"),
}
VERSIONS = {
    "PhishSecure_Report_University": ["arjun", "varishtha"],
    "PhishSecure_Report_Arjun_Sharma": ["arjun"],
    "PhishSecure_Report_Varishtha_Joshi": ["varishtha"],
}

TEXT_WIDTH_IN = 8.27 - 1.5 - 1.0  # A4 width minus left and right margins = 5.77"
MAX_FIG_WIDTH_IN = 5.7
MAX_FIG_HEIGHT_IN = 7.9
KEEP_TOGETHER_ROWS = 21  # tables up to this many rows (incl. header) are never split
BODY_FONT = "Times New Roman"
CAPTION_FONT = "Garamond"
CODE_FONT = "Consolas"


# ===================================================================================
# Small XML helpers (python-docx has no API for fields, page-number format, shading)
# ===================================================================================
def set_run_font(rpr_owner, name: str) -> None:
    """Set the font for all scripts (Latin, complex, East Asian) and drop theme fonts.

    `rpr_owner` is a style or a run. Without this, Word keeps the theme font (Calibri /
    Calibri Light) for headings even when font.name is set.
    """
    rpr = rpr_owner.element.get_or_add_rPr() if hasattr(rpr_owner, "element") else rpr_owner
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    for attr in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
        rfonts.attrib.pop(qn(f"w:{attr}"), None)
    for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
        rfonts.set(qn(f"w:{attr}"), name)


def add_field(paragraph, instruction: str, placeholder: str = "") -> None:
    """Insert a Word field such as PAGE or TOC (Word fills it in on update / F9)."""
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    begin.set(qn("w:dirty"), "true")  # ask Word to refresh it
    run._r.append(begin)
    run = paragraph.add_run()
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {instruction} "
    run._r.append(instr)
    run = paragraph.add_run()
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    run._r.append(sep)
    paragraph.add_run(placeholder)
    run = paragraph.add_run()
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(end)


def set_page_numbers(section, fmt: str, start: int) -> None:
    """Page numbers of this section: fmt 'lowerRoman' or 'decimal', starting at `start`."""
    sect_pr = section._sectPr
    pg = sect_pr.find(qn("w:pgNumType"))
    if pg is None:
        pg = OxmlElement("w:pgNumType")
        sect_pr.append(pg)
    pg.set(qn("w:fmt"), fmt)
    pg.set(qn("w:start"), str(start))


def shade(element_pr, fill_hex: str) -> None:
    """Grey background for a table cell (tcPr) or a paragraph (pPr)."""
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    element_pr.append(shd)


def repeat_header_row(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


def keep_row_together(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:cantSplit")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


def png_size(path: Path) -> tuple[int, int]:
    """Width and height in pixels, read from the PNG header (no image library needed)."""
    data = path.read_bytes()[:24]
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


# ===================================================================================
# Styles
# ===================================================================================
def para_style(doc, name: str, base: str | None = "Normal", style_id: str | None = None):
    """Get or create a paragraph style. `style_id` is needed for Word's built-in styles
    (e.g. "TOC1" for "toc 1"): with any other ID, Word treats our style as a different
    one, renames it ("TOC 11") and ignores it when it builds the table of contents."""
    styles = doc.styles
    try:
        style = styles[name]
    except KeyError:
        style = styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
        if base:
            style.base_style = styles[base]
        if style_id:  # a Word built-in style: real ID, and not marked as a custom style
            style.element.set(qn("w:styleId"), style_id)
            style.element.attrib.pop(qn("w:customStyle"), None)
    return style


def configure(style, font=BODY_FONT, size=12, bold=False, italic=False, align=None,
              before=0, after=0, spacing=1.5, page_break=False, keep_next=False,
              outline=None):  # fmt: skip
    style.font.size = Pt(size)
    style.font.bold = bold
    style.font.italic = italic
    style.font.color.rgb = RGBColor(0, 0, 0)
    set_run_font(style, font)
    pf = style.paragraph_format
    if align is not None:
        pf.alignment = align
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = spacing
    pf.page_break_before = page_break
    pf.keep_with_next = keep_next
    pf.widow_control = True
    if outline is not None:  # makes the paragraph a navigation-pane heading
        ppr = style.element.get_or_add_pPr()
        lvl = OxmlElement("w:outlineLvl")
        lvl.set(qn("w:val"), str(outline))
        ppr.append(lvl)
    return style


def setup_styles(doc) -> None:
    j, c, left = WD_ALIGN_PARAGRAPH.JUSTIFY, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.LEFT
    configure(doc.styles["Normal"], align=j, after=6)
    configure(doc.styles["Heading 1"], size=18, bold=True, align=c, after=18, page_break=True,
              keep_next=True)  # fmt: skip
    configure(doc.styles["Heading 2"], size=14, bold=True, align=left, before=12, after=6,
              keep_next=True)  # fmt: skip
    configure(doc.styles["Heading 3"], size=12, bold=True, align=left, before=12, after=6,
              keep_next=True)  # fmt: skip
    configure(para_style(doc, "Front Heading"), size=16, bold=True, align=c, after=18,
              page_break=True, keep_next=True, outline=0)  # fmt: skip
    configure(para_style(doc, "Abstract Heading"), size=16, bold=True, italic=True, align=c,
              after=24, page_break=True, keep_next=True, outline=0)  # fmt: skip
    configure(para_style(doc, "Abstract Text"), italic=True, align=j)
    configure(para_style(doc, "Figure Caption"), font=CAPTION_FONT, size=10, bold=True,
              align=c, before=4, after=12, spacing=1.0)  # fmt: skip
    configure(para_style(doc, "Table Caption"), font=CAPTION_FONT, size=10, bold=True,
              align=c, before=10, after=4, spacing=1.0, keep_next=True)  # fmt: skip
    configure(para_style(doc, "Figure Body"), align=c, before=6, after=0, spacing=1.0,
              keep_next=True)  # fmt: skip
    configure(para_style(doc, "Table Text"), size=10, align=left, spacing=1.0)
    configure(para_style(doc, "Code Block"), font=CODE_FONT, size=8, align=left, spacing=1.0)
    configure(para_style(doc, "Cover Text"), align=c, spacing=1.15)
    for name in ("List Bullet", "List Number"):
        configure(doc.styles[name], align=j, after=3)
    # Entry styles that Word uses when it builds the TOC / list of figures / tables.
    for level, indent in ((1, 0.0), (2, 0.3), (3, 0.6)):
        # Level 1 is also used by the lists of figures and tables (TOC \t "...,1").
        st = configure(para_style(doc, f"toc {level}", style_id=f"TOC{level}"), size=12,
                       align=left, after=3, spacing=1.0)  # fmt: skip
        st.paragraph_format.left_indent = Inches(indent)
        st.paragraph_format.tab_stops.add_tab_stop(
            Inches(TEXT_WIDTH_IN - 0.01), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS
        )
    st = configure(para_style(doc, "table of figures", style_id="TableofFigures"), size=12,
                   align=left, after=3, spacing=1.0)  # fmt: skip
    st.paragraph_format.tab_stops.add_tab_stop(
        Inches(TEXT_WIDTH_IN - 0.01), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS
    )


def setup_page(section) -> None:
    section.page_width, section.page_height = Mm(210), Mm(297)
    section.top_margin = section.bottom_margin = Inches(1)
    section.left_margin, section.right_margin = Inches(1.5), Inches(1)
    section.header_distance = section.footer_distance = Inches(0.5)


def page_number_footer(section) -> None:
    section.footer.is_linked_to_previous = False
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_field(p, "PAGE", "1")
    for run in p.runs:
        set_run_font(run._r.get_or_add_rPr(), BODY_FONT)
        run.font.size = Pt(12)


# ===================================================================================
# The Report class: report_content.py calls these methods
# ===================================================================================
class Report:
    def __init__(self, doc, data: dict):
        self.doc = doc
        self.data = data
        self.chapter = None  # "1".."6" or "A".."C": used to check figure/table numbers
        self.counts = {"figure": 0, "table": 0}
        self.screenshots_used: list[str] = []

    # --- text ---
    def _runs(self, paragraph, text: str) -> None:
        """Add text with **bold**, *italic* and `code` markup."""
        for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)", text):
            if not part:
                continue
            if part.startswith("**"):
                paragraph.add_run(part[2:-2]).bold = True
            elif part.startswith("`"):
                run = paragraph.add_run(part[1:-1])
                set_run_font(run._r.get_or_add_rPr(), CODE_FONT)
                run.font.size = Pt(10.5)
            elif part.startswith("*"):
                paragraph.add_run(part[1:-1]).italic = True
            else:
                paragraph.add_run(part)

    def p(self, text: str, style: str | None = None, align=None):
        paragraph = self.doc.add_paragraph(style=style)
        self._runs(paragraph, text)
        if align is not None:
            paragraph.alignment = align
        return paragraph

    def bullets(self, items: list[str]) -> None:
        for item in items:
            self.p(item, style="List Bullet")

    def numbered(self, items: list[str]) -> None:
        for i, item in enumerate(items, 1):
            paragraph = self.p(f"{i}. {item}")
            paragraph.paragraph_format.left_indent = Inches(0.3)
            paragraph.paragraph_format.first_line_indent = Inches(-0.25)
            paragraph.paragraph_format.space_after = Pt(3)

    def code(self, text: str) -> None:
        for line in text.rstrip("\n").split("\n"):
            paragraph = self.doc.add_paragraph(style="Code Block")
            paragraph.add_run(line if line else " ")
            shade(paragraph._p.get_or_add_pPr(), "F2F2F2")
        self.doc.add_paragraph().paragraph_format.space_after = Pt(0)

    # --- headings ---
    def h1(self, text: str, chapter: str | None = None) -> None:
        self.chapter = chapter
        self.counts = {"figure": 0, "table": 0}
        self.doc.add_paragraph(text, style="Heading 1")

    def h2(self, text: str) -> None:
        self.doc.add_paragraph(text, style="Heading 2")

    def h3(self, text: str) -> None:
        self.doc.add_paragraph(text, style="Heading 3")

    def _check_number(self, kind: str, number: str) -> None:
        """Figure/table numbers are written by hand in the text; make sure they are in
        order (3.1, 3.2, ...) inside the current chapter, so a reference can't be wrong."""
        self.counts[kind] += 1
        expected = f"{self.chapter}.{self.counts[kind]}"
        if number != expected:
            raise ValueError(f"{kind} {number} should be numbered {expected}")

    # --- figures and tables ---
    def figure(self, number: str, path: Path, caption: str, width: float | None = None) -> None:
        self._check_number("figure", number)
        path = Path(path)
        if not path.exists():
            self.p(f"[MISSING: {path.name}]", align=WD_ALIGN_PARAGRAPH.CENTER)
        else:
            px_w, px_h = png_size(path)
            w = width or MAX_FIG_WIDTH_IN
            w = min(w, MAX_FIG_WIDTH_IN, MAX_FIG_HEIGHT_IN * px_w / px_h)
            paragraph = self.doc.add_paragraph(style="Figure Body")
            paragraph.add_run().add_picture(str(path), width=Inches(w))
            if path.parent.name == "screenshots":
                self.screenshots_used.append(path.name)
        self.doc.add_paragraph(f"Figure {number}: {caption}", style="Figure Caption")

    def table(self, number: str, caption: str, header: list[str], rows: list[list[str]],
              widths: list[float], font_size: float = 10, caption_style="Table Caption") -> None:  # fmt: skip
        if number:
            self._check_number("table", number)
            self.doc.add_paragraph(f"Table {number}: {caption}", style=caption_style)
        assert abs(sum(widths)) <= TEXT_WIDTH_IN + 0.01, f"table {number} is too wide"
        table = self.doc.add_table(rows=1, cols=len(header))
        table.style = self.doc.styles["Table Grid"]
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = False
        all_rows = [header, *rows]
        for r_index, values in enumerate(all_rows):
            row = table.rows[0] if r_index == 0 else table.add_row()
            keep_row_together(row)
            for c_index, value in enumerate(values):
                cell = row.cells[c_index]
                cell.width = Inches(widths[c_index])
                paragraph = cell.paragraphs[0]
                paragraph.style = self.doc.styles["Table Text"]
                self._runs(paragraph, str(value))
                for run in paragraph.runs:
                    run.font.size = Pt(font_size)
                    if r_index == 0:
                        run.bold = True
                if r_index == 0:
                    shade(cell._tc.get_or_add_tcPr(), "D9D9D9")
                    paragraph.paragraph_format.keep_with_next = True
        repeat_header_row(table.rows[0])
        if len(all_rows) <= KEEP_TOGETHER_ROWS:
            # Short table: keep every row with the next, so Word moves the whole table
            # (and its caption) to the next page instead of splitting it.
            for row in table.rows[:-1]:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        paragraph.paragraph_format.keep_with_next = True
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(4)

    def page_break(self) -> None:
        self.doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# ===================================================================================
# Front matter (the only part that differs between the three versions)
# ===================================================================================
def cover(doc, students: list[tuple[str, str]]) -> None:
    def line(text, size, bold=True, before=0, after=0):
        paragraph = doc.add_paragraph(style="Cover Text")
        run = paragraph.add_run(text)
        run.font.size = Pt(size)
        run.bold = bold
        paragraph.paragraph_format.space_before = Pt(before)
        paragraph.paragraph_format.space_after = Pt(after)
        return paragraph

    line("MAJOR PROJECT REPORT", 18, after=6)
    line("on", 18, after=6)
    line(f"“{TITLE}”", 18, after=14)
    line("Submitted in partial fulfillment of the requirements for the award of the degree of",
         18, after=10)  # fmt: skip
    line("BACHELOR OF TECHNOLOGY", 18, after=4)
    line("in", 18, after=4)
    line("COMPUTER SCIENCE AND ENGINEERING", 18, after=14)
    logo = doc.add_paragraph(style="Cover Text")
    logo.add_run().add_picture(str(LOGO_FILE), width=LOGO_SIZE[0], height=LOGO_SIZE[1])
    logo.paragraph_format.space_after = Pt(14)
    line("Submitted By:", 14, after=2)
    for name, reg in students:
        line(f"{name} ({reg})", 14, after=2)
    line("Under the Supervision of", 14, before=10, after=2)
    line(f"{GUIDE_NAME} ({GUIDE_DESIGNATION})", 14, after=20)
    line("Department of Computer Science and Engineering", 16, after=2)
    line("JECRC University, Jaipur", 16, after=2)
    line(f"Session: {SESSION}", 16)


def signature_blocks(doc, students: list[tuple[str, str]]) -> None:
    """One signature block per student, on the right (two side by side for the team)."""
    table = doc.add_table(rows=3, cols=len(students) if len(students) > 1 else 2)
    for col, (name, reg) in enumerate(students):
        c = col if len(students) > 1 else 1
        for row, (text, bold) in enumerate(
            [("Signature of Student", False), (name, True), (f"(Reg. No. {reg})", False)]
        ):
            paragraph = table.rows[row].cells[c].paragraphs[0]
            paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT if len(students) == 1 else (
                WD_ALIGN_PARAGRAPH.CENTER)  # fmt: skip
            paragraph.paragraph_format.space_after = Pt(0)
            run = paragraph.add_run(text)
            run.bold = bold
            run.font.size = Pt(11 if "FILL" in text else 12)


def declaration(doc, students) -> None:
    doc.add_paragraph("DECLARATION", style="Front Heading")
    title = f"“{TITLE}”"
    supervision = (f"under the supervision of {GUIDE_NAME}, {GUIDE_DESIGNATION}, Department of "
                   "Computer Science & Engineering, JECRC University, Jaipur.")  # fmt: skip
    if len(students) > 1:
        names = " and ".join(n for n, _ in students)
        text = (f"We, {names}, certify that our major project work embodied in this Report "
                f"entitled {title} is our own bonafide work carried out by us {supervision}")  # fmt: skip
    else:
        text = (f"I, {students[0][0]}, certify that my major project work embodied in this "
                f"Report entitled {title} is my own bonafide work carried out by me {supervision}")  # fmt: skip
    text += (" The work is original and has not been submitted earlier as a whole or in part "
             "for the award of any degree/diploma at this or any other Institution / University "
             "in India or abroad.")  # fmt: skip
    doc.add_paragraph(text).paragraph_format.space_after = Pt(24)
    doc.add_paragraph("Date:").paragraph_format.space_after = Pt(0)
    doc.add_paragraph("Place: Jaipur").paragraph_format.space_after = Pt(30)
    signature_blocks(doc, students)
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(48)
    p.paragraph_format.space_after = Pt(0)
    p.add_run("Counter Signature")
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(0)
    p.add_run(GUIDE_NAME).bold = True
    doc.add_paragraph("Guide")


def certificate(doc, students) -> None:
    doc.add_paragraph("CERTIFICATE", style="Front Heading")
    names = ", ".join(n for n, _ in students)
    regs = ", ".join(r for _, r in students)
    doc.add_paragraph(
        f"This is to certify that the Major Project titled “{TITLE}” has been "
        f"successfully completed by: {names}, Reg. No. {regs} under my supervision during "
        "VII Semester of B.Tech. (CSE), JECRC University, Jaipur."
    ).paragraph_format.space_after = Pt(60)

    table = doc.add_table(rows=1, cols=2)
    blocks = [
        ["(Project Guide Signature)", f"Name: {GUIDE_NAME}", f"Designation: {GUIDE_DESIGNATION}"],
        ["(HOD Signature)", "Head, Department of CSE"],
    ]
    for col, lines in enumerate(blocks):
        cell = table.rows[0].cells[col]
        for i, text in enumerate(lines):
            paragraph = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
            paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT if col == 0 else WD_ALIGN_PARAGRAPH.RIGHT
            paragraph.paragraph_format.space_after = Pt(0)
            paragraph.add_run(text)
    p = doc.add_paragraph("(Dean Signature)")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(72)
    p.paragraph_format.space_after = Pt(0)
    p = doc.add_paragraph("Dean, School of Engineering")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER


def acknowledgement(doc, students) -> None:
    doc.add_paragraph("ACKNOWLEDGEMENT", style="Front Heading")
    team = len(students) > 1
    we, our, us = ("We", "our", "us") if team else ("I", "my", "me")
    paragraphs = [
        f"{we} would like to thank {our} guide, {GUIDE_NAME}, {GUIDE_DESIGNATION}, Department "
        f"of Computer Science and Engineering, for guiding {us} through this project. "
        f"The questions asked during {our} reviews made {us} test every claim before writing "
        "it down, and helped us keep the project simple enough to explain."
        if team
        else f"I would like to thank my guide, {GUIDE_NAME}, {GUIDE_DESIGNATION}, Department of "
        "Computer Science and Engineering, for guiding me through this project. The questions "
        "asked during my reviews made me test every claim before writing it down, and helped "
        "me keep the project simple enough to explain.",
        f"{we} are thankful to the Head of the Department of Computer Science and Engineering "
        "and to all the faculty members of the department for their support, and to JECRC "
        f"University, Jaipur, for giving {us} the opportunity and the facilities to do this work."
        if team
        else "I am thankful to the Head of the Department of Computer Science and Engineering "
        "and to all the faculty members of the department for their support, and to JECRC "
        "University, Jaipur, for giving me the opportunity and the facilities to do this work.",
        f"{we} also thank {our} {'families' if team else 'family'} for their patience and "
        f"encouragement, and {our} friends and classmates who tried the app and told {us} "
        "honestly when an explanation was hard to understand.",
    ]
    for text in paragraphs:
        doc.add_paragraph(text)
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(36)
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p.add_run("\n".join(name for name, _ in students)).bold = True


def abstract(doc, data) -> None:
    doc.add_paragraph("ABSTRACT", style="Abstract Heading")
    text = report_content.abstract_text(data)
    words = len(text.split())
    if not 150 <= words <= 200:
        raise ValueError(f"The abstract has {words} words; the rule is 150-200")
    data["abstract_words"] = words
    doc.add_paragraph(text, style="Abstract Text")
    p = doc.add_paragraph(style="Abstract Text")
    p.paragraph_format.space_before = Pt(12)
    p.add_run("Keywords: ").bold = True
    p.add_run(report_content.KEYWORDS)


def toc_page(doc, heading: str, instruction: str, placeholder: str) -> None:
    doc.add_paragraph(heading, style="Front Heading")
    add_field(doc.add_paragraph(), instruction, placeholder)


def abbreviations(doc) -> None:
    doc.add_paragraph("LIST OF ABBREVIATIONS", style="Front Heading")
    rows = sorted(report_content.ABBREVIATIONS, key=lambda r: r[0].upper())
    table = doc.add_table(rows=0, cols=2)
    for short, full in rows:
        cells = table.add_row().cells
        cells[0].width, cells[1].width = Inches(1.3), Inches(4.4)
        for cell, text, bold in ((cells[0], short, True), (cells[1], full, False)):
            paragraph = cell.paragraphs[0]
            paragraph.paragraph_format.space_after = Pt(2)
            paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
            paragraph.add_run(text).bold = bold


# ===================================================================================
# Data: every number in the report comes from here
# ===================================================================================
def run_pytest() -> dict:
    """Run the real test suite now and count tests per file."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )  # fmt: skip
    summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    passed = re.search(r"(\d+) passed", summary)
    failed = re.search(r"(\d+) failed", summary)
    seconds = re.search(r"in ([\d.]+)s", summary)
    collect = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )  # fmt: skip
    per_file: dict[str, int] = {}
    for line in collect.stdout.splitlines():
        if "::" in line:
            name = line.split("::")[0].replace("\\", "/").split("/")[-1]
            per_file[name] = per_file.get(name, 0) + 1
    return {
        "passed": int(passed.group(1)) if passed else None,
        "failed": int(failed.group(1)) if failed else 0,
        "seconds": seconds.group(1) if seconds else None,
        "summary": summary,
        "per_file": per_file,
    }


def load_data() -> dict:
    results = PROJECT_ROOT / "ml" / "results"
    data = {
        "metrics": json.loads((results / "metrics.json").read_text(encoding="utf-8")),
        "comparison": list(csv.DictReader((results / "comparison.csv").open(encoding="utf-8"))),
        "test_urls": list(
            csv.DictReader((results / "test_urls_results.csv").open(encoding="utf-8"))
        ),
        "test_urls_input": list(
            csv.DictReader((PROJECT_ROOT / "data" / "test_urls.csv").open(encoding="utf-8"))
        ),
        "brands": len(
            json.loads((PROJECT_ROOT / "data" / "brands.json").read_text("utf-8"))["brands"]
        ),  # fmt: skip
        "official_domains": len(
            json.loads((PROJECT_ROOT / "data" / "official_domains.json").read_text("utf-8"))[
                "domains"
            ]  # fmt: skip
        ),
        "commits": int(
            subprocess.run(
                ["git", "rev-list", "--count", "HEAD"],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
            ).stdout.strip()
            or 0
        ),  # fmt: skip
    }
    print("Running the test suite (python -m pytest -q) ...")
    data["pytest"] = run_pytest()
    print("  ", data["pytest"]["summary"])
    return data


def extract_logo() -> None:
    """Copy word/media/image1.png (the JECRC logo) out of the university's sample .docx."""
    if LOGO_FILE.exists():
        return
    LOGO_FILE.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(SAMPLE_DOCX) as z:
        LOGO_FILE.write_bytes(z.read("word/media/image1.png"))


# ===================================================================================
# Build
# ===================================================================================
def build(filename: str, student_keys: list[str], data: dict) -> tuple[Path, Report]:
    students = [STUDENTS[k] for k in student_keys]
    doc = Document()
    doc.core_properties.title = "PhishSecure Major Project Report"
    doc.core_properties.author = ", ".join(n for n, _ in students)
    setup_styles(doc)

    # Section 1: cover page, no page number.
    setup_page(doc.sections[0])
    cover(doc, students)

    # Section 2: front matter, page numbers i, ii, iii ...
    front = doc.add_section(WD_SECTION.NEW_PAGE)
    setup_page(front)
    page_number_footer(front)
    set_page_numbers(front, "lowerRoman", 1)
    declaration(doc, students)
    certificate(doc, students)
    acknowledgement(doc, students)
    abstract(doc, data)
    note = "Right-click here and choose Update Field (or press F9) to build this list."
    toc_page(doc, "TABLE OF CONTENTS",
             'TOC \\o "1-3" \\h \\z \\t "Front Heading,1,Abstract Heading,1"', note)  # fmt: skip
    toc_page(doc, "LIST OF TABLES", 'TOC \\h \\z \\t "Table Caption,1"', note)
    toc_page(doc, "LIST OF FIGURES", 'TOC \\h \\z \\t "Figure Caption,1"', note)
    abbreviations(doc)

    # Section 3: Chapter 1 to the end, page numbers 1, 2, 3 ...
    body = doc.add_section(WD_SECTION.NEW_PAGE)
    setup_page(body)
    page_number_footer(body)
    set_page_numbers(body, "decimal", 1)
    report = Report(doc, data)
    report_content.write_body(report, data)

    out = REPORT_DIR / f"{filename}.docx"
    doc.save(out)
    return out, report


def check_screenshots(report: Report) -> None:
    """Every screenshot in report/screenshots/ must appear exactly once."""
    available = sorted(p.name for p in (REPORT_DIR / "screenshots").glob("*.png"))
    used = sorted(report.screenshots_used)
    missing = [n for n in available if n not in used]
    twice = sorted({n for n in used if used.count(n) > 1})
    if missing or twice:
        raise ValueError(f"screenshots missing: {missing}, used twice: {twice}")
    print(f"  all {len(available)} screenshots used exactly once")


def export_pdfs(paths: list[Path]) -> bool:
    script = REPORT_DIR / "export_pdf.ps1"
    print("Updating fields and exporting PDFs with Microsoft Word ...")
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
             *[str(p) for p in paths]],
            capture_output=True, text=True, timeout=900,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        print("  Word export failed:", type(error).__name__)
        return False
    print(result.stdout.strip())
    if result.returncode != 0:
        print("  Word export failed:", result.stderr.strip()[:800])
        return False
    return True


def main() -> None:
    extract_logo()
    data = load_data()
    paths = []
    for filename, keys in VERSIONS.items():
        path, report = build(filename, keys, data)
        check_screenshots(report)
        print("Wrote", path.relative_to(PROJECT_ROOT))
        paths.append(path)
    print(f"Abstract: {data['abstract_words']} words")
    if "--no-pdf" in sys.argv:
        return
    if not export_pdfs(paths):
        print(
            "\nManual steps: open each .docx in Word, press Ctrl+A then F9 (choose 'Update "
            "entire table' if asked), press F9 again so page numbers settle, save, then "
            "File > Save As > PDF."
        )


if __name__ == "__main__":
    main()
