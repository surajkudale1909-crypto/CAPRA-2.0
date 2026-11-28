"""Generate the CAPRA IEEE-conference paper (paper/CAPRA_IEEE_Paper.docx).

Usage:
    pip install python-docx matplotlib pillow
    python paper/generate_paper.py

Everything is regenerated from scratch in ~1 second: the two figure PNGs
(paper/figures/) and the styled two-column Word document next to this script.
Edit the TEXT CONSTANTS below to change the paper, then re-run.
"""

import math
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from docx import Document  # noqa: E402
from docx.enum.section import WD_SECTION  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Inches, Pt  # noqa: E402
from PIL import Image, ImageDraw, ImageFont  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIGS = os.path.join(HERE, "figures")
DOCX_OUT = os.path.join(HERE, "CAPRA_IEEE_Paper.docx")
os.makedirs(FIGS, exist_ok=True)

# --------------------------------------------------------------------------
# Editable paper metadata — change these before regenerating.
# --------------------------------------------------------------------------
PAPER_TITLE = (
    "CAPRA: A Context-Aware Mobile Application Privacy Risk Analyzer with "
    "Machine Learning and Multi-Signal Threat Intelligence"
)
AUTHORS = "Suraj, Omraj, Ishan, and Samriddhi"
AFFILIATION = (
    "Group 8, Department of Computer Science and Engineering (AI)",
    "Vishwakarma Institute of Technology, Pune, India",
)


# ---------------------------------------------------------------- FIG 1
def build_architecture_figure(path: str) -> None:
    W, H = 1500, 860
    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)

    def font(sz, bold=True):
        try:
            return ImageFont.truetype("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf", sz)
        except Exception:
            return ImageFont.load_default()

    def box(xy, text, fill, outline, sz=21, bold=True, sub=None):
        d.rounded_rectangle(xy, radius=14, fill=fill, outline=outline, width=3)
        x0, y0, x1, y1 = xy
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        if sub:
            d.text((cx, cy - 14), text, font=font(sz, bold), fill=outline, anchor="mm")
            d.text((cx, cy + 16), sub, font=font(sz - 5, False), fill=outline, anchor="mm")
        else:
            d.text((cx, cy), text, font=font(sz, bold), fill=outline, anchor="mm")

    def arrow(x0, y0, x1, y1, w=5):
        d.line([x0, y0, x1, y1], fill="#334155", width=w)
        ang = math.atan2(y1 - y0, x1 - x0)
        L = 14
        for s in (2.6, -2.6):
            d.line(
                [x1, y1, x1 - L * math.cos(ang + s), y1 - L * math.sin(ang + s)],
                fill="#334155",
                width=w,
            )

    navy = "#1e3a5f"
    box((30, 330, 260, 470), "Android APK", "#eef2f7", navy, sub="untrusted input")

    stages = [
        ("1. Threat Intelligence", "VirusTotal v3 + hash DB"),
        ("2. Manifest & Category", "androguard, 13 categories"),
        ("3. Context Heuristics", "baselines + 9 collusion combos"),
        ("4. ML Inference", "Gradient Boosting, 213 perms"),
        ("5. Static Analysis", "trackers, secrets, reachability"),
    ]
    y = 60
    for t, s in stages:
        box((330, y, 800, y + 110), t, "#eef2f7", navy, sz=19, sub=s)
        arrow(265, 400, 328, y + 55)
        arrow(802, y + 55, 880, 430)
        y += 150

    box(
        (885, 355, 1135, 505),
        "6. Risk Fusion",
        "#fde9d9",
        "#b45309",
        sz=21,
        sub="50 / 35 / 15 + override",
    )
    arrow(1137, 430, 1195, 430)

    box(
        (1198, 130, 1470, 250),
        "Desktop GUI",
        "#e8f5e9",
        "#1b5e20",
        sz=19,
        sub="gauge, tables, history",
    )
    box(
        (1198, 370, 1470, 490), "Web Dashboard", "#e8f5e9", "#1b5e20", sz=19, sub="upload, REST API"
    )
    box(
        (1198, 610, 1470, 730),
        "CLI & Reports",
        "#e8f5e9",
        "#1b5e20",
        sz=19,
        sub="MD / JSON, terminal",
    )
    arrow(1320, 430, 1320, 253)
    arrow(1320, 430, 1320, 492)
    arrow(1320, 430, 1320, 608)

    box(
        (330, 780, 1135, 850),
        "7. SQLite Audit History & Comparative Diff Audits",
        "#f1f5f9",
        "#475569",
        sz=18,
    )
    arrow(1010, 507, 1010, 778)

    img.save(path)


# ---------------------------------------------------------------- FIG 2
def build_model_figure(path: str) -> None:
    metrics = ["Accuracy", "F1", "ROC-AUC"]
    rf = [0.8577, 0.8717, 0.9379]
    gb = [0.8752, 0.8913, 0.9542]
    x = range(len(metrics))
    fig, ax = plt.subplots(figsize=(6.2, 2.6), dpi=200)
    b1 = ax.bar(
        [i - 0.18 for i in x],
        rf,
        0.34,
        label="Random Forest",
        color="#9aa5b1",
        edgecolor="black",
        linewidth=0.6,
        hatch="//",
    )
    b2 = ax.bar(
        [i + 0.18 for i in x],
        gb,
        0.34,
        label="Gradient Boosting",
        color="#1f3b57",
        edgecolor="black",
        linewidth=0.6,
    )
    ax.set_ylim(0.80, 1.00)
    ax.set_ylabel("5-fold CV mean")
    ax.set_xticks(list(x))
    ax.set_xticklabels(metrics)
    ax.legend(fontsize=8, frameon=False, loc="lower right")
    for bars in (b1, b2):
        for b in bars:
            ax.annotate(
                f"{b.get_height():.3f}",
                (b.get_x() + b.get_width() / 2, b.get_height()),
                ha="center",
                va="bottom",
                fontsize=7,
            )
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------- DOCX helpers
def set_columns(section, num):
    sectPr = section._sectPr
    cols = sectPr.find(qn("w:cols"))
    if cols is None:
        cols = OxmlElement("w:cols")
        sectPr.append(cols)
    cols.set(qn("w:num"), str(num))
    cols.set(qn("w:space"), "360")


def add_page_number(section):
    p = section.header.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    run._r.addnext(fld)


def build_document() -> None:
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Times New Roman"
    st.font.size = Pt(10)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")

    sec1 = doc.sections[0]
    sec1.top_margin, sec1.bottom_margin = Inches(0.75), Inches(1.0)
    sec1.left_margin, sec1.right_margin = Inches(0.625), Inches(0.625)
    add_page_number(sec1)

    def para(
        text,
        size=10,
        bold=False,
        italic=False,
        align=None,
        indent=False,
        space_after=2,
        space_before=0,
    ):
        p = doc.add_paragraph()
        if align is not None:
            p.alignment = align
        pf = p.paragraph_format
        pf.space_after = Pt(space_after)
        pf.space_before = Pt(space_before)
        if indent:
            pf.first_line_indent = Inches(0.22)
        r = p.add_run(text)
        r.font.size = Pt(size)
        r.bold = bold
        r.italic = italic
        return p

    def body(text, first=False, space_before=0):
        return para(
            text, align=WD_ALIGN_PARAGRAPH.JUSTIFY, indent=not first, space_before=space_before
        )

    def section_head(text):
        return para(text, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_before=8, space_after=4)

    def sub_head(text):
        return para(text, bold=True, italic=True, space_before=5, space_after=2)

    def table_caption(text):
        return para(
            text, size=8, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_before=6, space_after=2
        )

    def fig_caption(text):
        return para(text, size=8, align=WD_ALIGN_PARAGRAPH.CENTER, space_before=2, space_after=6)

    def ieee_table(rows, header=True):
        t = doc.add_table(rows=len(rows), cols=len(rows[0]))
        t.style = "Table Grid"
        for i, row in enumerate(rows):
            for j, val in enumerate(row):
                cell = t.cell(i, j)
                cell.text = ""
                p = cell.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER if j > 0 else WD_ALIGN_PARAGRAPH.LEFT
                r = p.add_run(str(val))
                r.font.size = Pt(8)
                r.bold = header and i == 0
        tblPr = t._tbl.tblPr
        borders = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            el = OxmlElement(f"w:{edge}")
            if edge in ("top", "bottom") or (header and edge == "insideH"):
                el.set(qn("w:val"), "single")
                el.set(qn("w:sz"), "6")
            else:
                el.set(qn("w:val"), "none")
            borders.append(el)
        tblPr.append(borders)
        return t

    # ================= TITLE BLOCK =================
    para(PAPER_TITLE, size=22, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=8)
    para(AUTHORS, size=11, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=1)
    for aff in AFFILIATION:
        para(aff, size=9, italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=1)
    para("", size=6, space_after=4)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    r = p.add_run("Abstract—")
    r.bold = True
    r.italic = True
    r.font.size = Pt(9)
    r = p.add_run(
        "Android applications increasingly over-request dangerous permissions, "
        "yet existing detectors reduce the problem to a malicious-or-benign "
        "decision and ignore the privacy-risk continuum and the app's declared "
        "function. We present CAPRA, a context-aware mobile application privacy "
        "risk analyzer that fuses five independent signals: multi-source threat "
        "intelligence (VirusTotal v3 and an offline hash database with persistent "
        "caching), category-aware permission heuristics driven by empirical store "
        "baselines (200 apps across 28 categories) and a nine-detector "
        "exfiltration-combination matrix, a gradient-boosting classifier trained "
        "on 4,464 real applications with 213 permission features (accuracy 0.875, "
        "F1 0.891, ROC-AUC 0.954 under five-fold stratified cross-validation, "
        "with a 0.45 decision threshold calibrated on out-of-fold predictions), "
        "bytecode static analysis covering tracker signatures, secret detection, "
        "and inter-method exfiltration reachability, and an attack-surface model "
        "of exported components. A weighted fusion with a threat-intelligence "
        "override produces five-level verdicts, and a definitive classification "
        "scheme ensures no scan is ever left undecided. Context calibration "
        "achieved 94.6% agreement (139/147) with expert-labeled store categories "
        "while eliminating false-positive exfiltration alerts on benign "
        "applications. CAPRA ships as a hardened desktop GUI, web dashboard, and "
        "command-line tool with permanent audit history and 229 regression tests."
    )
    r.italic = True
    r.font.size = Pt(9)

    p = doc.add_paragraph()
    r = p.add_run("Index Terms—")
    r.bold = True
    r.italic = True
    r.font.size = Pt(9)
    r = p.add_run(
        "Android security, privacy risk assessment, malware detection, machine "
        "learning, threat intelligence, static analysis, context-aware computing."
    )
    r.italic = True
    r.font.size = Pt(9)

    # ================= TWO-COLUMN BODY =================
    sec2 = doc.add_section(WD_SECTION.CONTINUOUS)
    sec2.top_margin, sec2.bottom_margin = Inches(0.75), Inches(1.0)
    sec2.left_margin, sec2.right_margin = Inches(0.625), Inches(0.625)
    set_columns(sec2, 2)

    # ---------- I ----------
    section_head("I. INTRODUCTION")
    body(
        "The Android permission system remains the primary gate between "
        "applications and sensitive user data, yet it is routinely abused. "
        "Studies since the early stages of the ecosystem documented systematic "
        "over-privilege, permission re-delegation, and data exfiltration through "
        "innocuous-looking utilities. Industrial defenses such as antivirus "
        "engines and VirusTotal reduce every file to a binary verdict, while "
        "academic machine-learning detectors classify applications as malware or "
        "benign. Neither view answers the question users and reviewers actually "
        "ask: how risky is this application for its stated purpose?",
        first=True,
    )
    body(
        "The missing dimension is context. ACCESS_FINE_LOCATION is expected in a "
        "navigation application and alarming in a flashlight; READ_SMS is central "
        "to a messaging client and indefensible in a calculator. A privacy risk "
        "model that ignores the declared function of the application produces "
        "both false alarms and false comfort."
    )
    body(
        "This paper presents CAPRA (Context-Aware Privacy Risk Analyzer), a "
        "multi-signal analysis platform that converts an untrusted APK into an "
        "explainable privacy risk score on a 0-100 scale with five verdict bands. "
        "CAPRA couples threat intelligence, context heuristics, machine learning, "
        "bytecode static analysis, and attack-surface metrics inside a single "
        "fused pipeline, and ships as a desktop workbench, a web dashboard, and a "
        "CLI."
    )
    body(
        "The design targets three audiences simultaneously. End users triage "
        "side-loaded or repackaged applications before installation; developers "
        "audit their own releases against category expectations; and researchers "
        "reproduce experiments from a pinned, regression-tested open codebase. "
        "Every score decomposes into attributed findings - suspicious "
        "permissions, triggered collusion combinations, tracker hits, "
        "exfiltration paths - so the verdict is never a black box. The "
        "evaluation in Section VI demonstrates that the fused model separates "
        "benign and malicious archetypes monotonically, that the context layer "
        "removes functionally justified false positives, and that the "
        "machine-learning stage matches published benchmarks on comparable "
        "permission corpora."
    )
    para("The contributions of this work are:", bold=True, space_before=2)
    body(
        "1) An eight-stage analysis pipeline that fuses threat intelligence, "
        "contextual heuristics, machine learning, and static bytecode analysis "
        "into a single explainable risk score (Section IV)."
    )
    body(
        "2) A context engine covering thirteen application categories, a "
        "nine-detector collusion/exfiltration matrix, and data-derived empirical "
        "baselines extracted from 200 store applications across 28 categories."
    )
    body(
        "3) A gradient-boosting risk classifier trained on 4,464 real "
        "applications with 213 permission features and a decision threshold "
        "(0.45) calibrated on out-of-fold predictions rather than assumed."
    )
    body(
        "4) A definitive threat-classification scheme in which every scan "
        "resolves to an explicit verdict, backed by VirusTotal v3 integration "
        "with graceful offline fallback."
    )
    body(
        "5) An open, hardened implementation (desktop GUI, web dashboard, CLI, "
        "SQLite audit history) validated by 229 regression tests and by "
        "calibration experiments achieving 94.6% category-detection accuracy."
    )

    # ---------- II ----------
    section_head("II. RELATED WORK")
    body(
        "Malware classification. Zhou and Jiang dissected real Android malware "
        "families and established behavior-based taxonomy; Arp et al. introduced "
        "Drebin, combining manifest and API features with an explainable linear "
        "model; Burguera et al. proposed Crowdroid for behavior-based detection. "
        "These systems target malware families, not privacy risk in legitimate "
        "applications.",
        first=True,
    )
    body(
        "Datasets and measurement. AndroZoo collects millions of applications for "
        "research, and the CIC-AndMal2017 family provides labeled Android malware "
        "and benign corpora. CAPRA trains on a 4,464-application permission "
        "corpus of the same lineage and pins the dataset hash for reproducibility."
    )
    body(
        "Permission and information-flow analysis. PScout and related work "
        "characterized the Android permission specification; Felt et al. analyzed "
        "why applications over-request; TaintDroid and FlowDroid deliver precise "
        "information-flow tracking at significant analysis cost. CAPRA "
        "complements these with a lightweight manifest-plus-bytecode approach "
        "suitable for interactive triage."
    )
    body(
        "Ecosystem tooling. VirusTotal aggregates antivirus verdicts; Exodus "
        "Privacy maintains open tracker signatures. CAPRA integrates both "
        "philosophies: live reputation where available, transparent offline "
        "heuristics otherwise. Unlike prior tools, CAPRA fuses intelligence, "
        "context, learning, and static signals into a calibrated risk continuum "
        "with a five-level verdict and fully explainable findings."
    )
    body(
        "Privacy risk scoring. Complementary efforts quantify data practices "
        "through privacy-policy analysis, data-flow studies, and permission "
        "taxonomies, and several commercial scanners assign reputation scores. "
        "However, these scores are typically opaque, uncalibrated against "
        "application function, and not reproducible offline. CAPRA contributes a "
        "fully open scoring contract - explicit weights, explicit bands, and "
        "golden regression tests - so that every reported point is attributable "
        "to a specific detector."
    )

    # ---------- III ----------
    section_head("III. SYSTEM ARCHITECTURE")
    body(
        "Fig. 1 shows the architecture. An untrusted APK enters an eight-stage "
        "pipeline; stages 1-5 run independently and stage 6 fuses their outputs. "
        "All front-ends (desktop GUI, web dashboard, CLI) share the same engine, "
        "and every scan is recorded in a SQLite audit history that supports "
        "scan-to-scan comparative diffs.",
        first=True,
    )
    doc.add_picture(os.path.join(FIGS, "fig1_architecture.png"), width=Inches(3.3))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    fig_caption(
        "Fig. 1. CAPRA system architecture. Five independent analysis stages feed "
        "a weighted risk fusion; results are served by three front-ends and "
        "persisted for comparative auditing."
    )
    table_caption("TABLE I. ANALYSIS PIPELINE STAGES")
    ieee_table(
        [
            ["Stage", "Module", "Purpose"],
            ["1. Threat intel", "threat_intel.py", "Hash DB + VirusTotal v3, cached"],
            ["2. Manifest & category", "extractor / category_detector", "Parse APK; 13 categories"],
            ["3. Context heuristics", "context_engine.py", "Baselines + collusion combos"],
            ["4. ML inference", "ml_pipeline.py", "Gradient-boosting permission risk"],
            [
                "5. Static analysis",
                "tracker / network / security",
                "Trackers, secrets, exfil paths",
            ],
            ["6. Risk fusion", "fusion_engine.py", "50/35/15 weighting + override"],
            ["7. Audit history", "history_manager.py", "SQLite record + diff comparison"],
            ["8. Reporting", "report_generator.py", "Terminal, Markdown, JSON exports"],
        ]
    )

    # ---------- IV ----------
    section_head("IV. METHODOLOGY")

    sub_head("A. Threat Intelligence and Definitive Classification")
    body(
        "Stage 1 hashes the APK (SHA-256/SHA-1/MD5) and consults an offline "
        "signature database of known malware and verified-benign samples before "
        "querying the VirusTotal v3 Files API. Responses are cached on disk and "
        "rate-limit events degrade gracefully to offline evaluation.",
        first=True,
    )
    body(
        "A key design decision is that no scan is ever left undecided. Raw "
        "intelligence may fail to recognize a hash; rather than reporting "
        '"unknown", CAPRA resolves such records against the fused risk: '
        "applications at Medium risk (46/100) or above are classified "
        "SUSPECTED_THREAT and the remainder NO_THREAT_DETECTED. Hard "
        "intelligence verdicts (MALICIOUS, VERIFIED_BENIGN, SUSPICIOUS) are "
        "preserved verbatim. Heuristic resolutions deliberately never trigger "
        "the fusion override, keeping scoring semantics stable."
    )

    sub_head("B. Context-Aware Permission Heuristics")
    body(
        "Stage 3 classifies every requested permission against a rule schema for "
        "thirteen categories: acceptable, suspicious (with penalty and reason), "
        "unexpected dangerous, or neutral. A collusion matrix of nine detectors "
        "(SMS interception, storage exfiltration, contact harvesting, location "
        "tracking, audio wiretapping, visual surveillance, call-log exfiltration, "
        "media-library exfiltration, and toll fraud) scores dangerous permission "
        "combinations rather than isolated permissions.",
        first=True,
    )
    body(
        "Expected functionality is modeled by explicit exemptions: location in "
        "navigation, camera in photography, SMS in messaging, media in players. "
        "Empirical baselines derived from 200 store applications across 28 "
        "categories (138 permission features) annotate findings with observed "
        "rarity, and the category auto-detector maps package names, labels, and "
        "manifests onto the taxonomy with calibrated confidence."
    )

    sub_head("C. Machine-Learning Risk Inference")
    body(
        "Stage 4 embeds requested permissions into a 213-dimensional binary "
        "vector and evaluates a gradient-boosting classifier. Model selection "
        "compared Random Forest and Gradient Boosting under five-fold stratified "
        "cross-validation (Table II); gradient boosting was selected on F1 and "
        "ROC-AUC. Rather than assuming the default 0.5 cut-off, the decision "
        "threshold was calibrated on out-of-fold predictions to maximize F1, "
        "yielding 0.45 (F1 0.8917, precision 0.8638, recall 0.9214).",
        first=True,
    )
    body(
        "Predictions are explainable: per-permission Gini importances surface "
        "the features that drove each decision, and the calibrated probability "
        "feeds the fusion stage as a continuous risk signal."
    )

    sub_head("D. Bytecode Static Analysis")
    body(
        "Stage 5 decompiles the DEX bytecode under hard time budgets and "
        "extracts tracker signatures (17 Exodus-style families), cleartext-HTTP "
        "endpoints and hardcoded IPs, obfuscation and dynamic-code-loading "
        "signals, and hardcoded secrets across five regex families (cloud keys, "
        "private keys, JWTs) with weighted penalties. A source-to-sink "
        "reachability analysis grades potential exfiltration paths (direct 0.90, "
        "call-graph 0.75, intra-class 0.65, capped at 25 points).",
        first=True,
    )

    sub_head("E. Risk Fusion")
    body(
        "Stage 6 combines contextual penalty (50%), machine-learning probability "
        "(35%), and attack-surface exposure (15%) into a 0-100 composite score "
        "with five bands (0-20 Safe, 21-45 Low, 46-70 Medium, 71-89 High, 90-100 "
        "Critical). A confirmed threat-intelligence flag forces a 98-100 "
        "override, and every adjustment is emitted as a human-readable finding, "
        "keeping the verdict fully auditable.",
        first=True,
    )
    body(
        "Formally, the composite score is S = 0.50*C + 0.35*M + 0.15*A, where C "
        "is the cumulative contextual penalty (bounded per detector family), M "
        "is the calibrated machine-learning probability scaled to 0-100, and A "
        "is the attack-surface score derived from exported component counts, "
        "unprotected deep links, and reachability evidence. Raw penalties are "
        "capped before fusion so no single detector can dominate, and the "
        "threat-override branches before the weighted sum when intelligence is "
        "conclusive."
    )

    # ---------- V ----------
    section_head("V. IMPLEMENTATION")
    body(
        "CAPRA is implemented in Python 3.9+ using androguard for APK parsing, "
        "scikit-learn for the model, FastAPI/uvicorn for the web dashboard, "
        "Tkinter for the desktop workbench, and SQLite for audit history. "
        "Reports are exported as rich terminal output, Markdown audit documents, "
        "and JSON.",
        first=True,
    )
    body(
        "Because the analyzers consume untrusted archives, the pipeline enforces "
        "hard input limits (500 MB APK size, 100k zip entries, 4 GB uncompressed "
        "output, 200:1 compression ratio) and stage timeouts (120 s manifest, "
        "300 s static analysis), all tunable through CAPRA_* environment "
        "variables. Model, rules, and signature data ship inside the repository "
        "so the tool operates fully offline; online intelligence is an optional "
        "enhancement. A 229-test regression suite, including golden behavioral "
        "tests, guards the scoring contract."
    )
    body(
        "The desktop workbench presents the composite score on a verdict-colored "
        "banded gauge, color-coded permission and collusion tables, per-scan "
        "exports (Markdown and JSON), and a history browser with two-scan "
        "comparative diffs; the web dashboard exposes the same engine over an "
        "upload form and a documented REST API. Theme, recent-file, and "
        "threat-intelligence preferences persist across sessions, and API keys "
        "are stored masked."
    )

    # ---------- VI ----------
    section_head("VI. EXPERIMENTAL EVALUATION")

    sub_head("A. Setup")
    body(
        "Experiments use the pinned 4,464-application corpus (2,533 malware, "
        "1,931 benign; 213 permission features; dataset SHA-256 recorded in the "
        "model provenance). All cross-validation is stratified and seeded, and "
        "reported metrics are fold means.",
        first=True,
    )

    sub_head("B. Machine-Learning Results")
    table_caption("TABLE II. CROSS-VALIDATED MODEL COMPARISON (5-FOLD MEANS)")
    ieee_table(
        [
            ["Model", "Accuracy", "Precision", "Recall", "F1", "ROC-AUC"],
            ["Random Forest", "0.858", "0.893", "0.852", "0.872", "0.938"],
            ["Gradient Boosting", "0.875", "0.882", "0.901", "0.891", "0.954"],
        ]
    )
    body(
        "Table II and Fig. 2 show the selection result: gradient boosting "
        "improves accuracy by 1.7 points, recall by 5 points, and ROC-AUC by 1.6 "
        "points. At the calibrated 0.45 threshold the out-of-fold F1 reaches "
        "0.8917.",
        space_before=4,
    )
    doc.add_picture(os.path.join(FIGS, "fig2_models.png"), width=Inches(3.1))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    fig_caption(
        "Fig. 2. Five-fold cross-validated model comparison. Gradient boosting "
        "(solid) outperforms random forest (hatched) across all reported metrics."
    )
    table_caption("TABLE III. OUT-OF-FOLD SCORE DISTRIBUTION BY CLASS")
    ieee_table(
        [
            ["Probability band", "Malware", "Benign"],
            ["0.0 - 0.2", "45", "1,195"],
            ["0.2 - 0.4", "107", "281"],
            ["0.4 - 0.6", "200", "236"],
            ["0.6 - 0.8", "266", "144"],
            ["0.8 - 1.0", "1,915", "75"],
        ]
    )
    body(
        "Mean predicted probability is 0.838 for malware versus 0.219 for benign "
        "applications (separation gap 0.619), evidencing strong class separation "
        "(Table III).",
        space_before=4,
    )

    sub_head("C. Context Calibration")
    body(
        "The context thesis is that identical permissions must be judged against "
        "the declared function. Table IV evaluates three permission families "
        "across matched and mismatched categories; expected-functionality "
        "categories score strictly lower in every case. Across five risk "
        "archetypes (minimal benign 2.0, common-permission benign 1.8, moderate "
        "risk 24.2, exfiltration-heavy 49.1, malware-like 74.0) the composite "
        "score increases monotonically. The category auto-detector achieved 94.6% "
        "accuracy (139/147) with mean confidence 0.82 when correct versus 0.44 "
        "when wrong.",
        first=True,
    )
    table_caption("TABLE IV. CONTEXT-AWARENESS: SAME PERMISSIONS, DIFFERENT CATEGORY")
    ieee_table(
        [
            ["Permission family", "Expected category", "Score", "Mismatched category", "Score"],
            [
                "CAMERA + MEDIA + INTERNET",
                "Camera/Photo",
                "1 (Safe)",
                "Flashlight / Calculator",
                "32 / 40",
            ],
            ["LOCATION + INTERNET", "Navigation", "1 (Safe)", "Flashlight / Calculator", "26 / 23"],
            ["READ_SMS + INTERNET", "Messaging", "5 (Safe)", "Flashlight / Calculator", "35 / 31"],
        ]
    )

    sub_head("D. Case Studies")
    table_caption("TABLE V. REPRESENTATIVE SCAN OUTCOMES")
    ieee_table(
        [
            ["Sample", "Score", "Verdict", "Classification"],
            ["Fossify Calculator (bundled)", "15", "Safe", "VERIFIED_BENIGN"],
            ["Spyware flashlight (synthetic)", "98", "Critical", "MALICIOUS (override)"],
            ["Side-loaded messaging mod", "65", "Medium", "SUSPECTED_THREAT"],
            ["Repackaged utility (unknown hash)", "5", "Safe", "NO_THREAT_DETECTED"],
        ]
    )
    body(
        "Table V illustrates the definitive classification contract: recognized "
        "samples receive intelligence verdicts, and unrecognized samples still "
        "end in an explicit threat-side or safe-side label derived from the fused "
        "score.",
        space_before=4,
    )

    sub_head("E. Robustness and Regression Testing")
    body(
        "The scoring contract is frozen by golden regression tests that pin "
        "verdict-band boundaries, the threat-override semantics, demo-scenario "
        "outcomes, and representative real-application scans (229 tests in "
        "total). Deterministic seeds make cross-validation and calibration "
        "reproducible, and the dataset and model payloads carry SHA-256 "
        "provenance. Untrusted-input hardening is validated by adversarial "
        "fixtures, including zip-bomb ratios, pathological entry counts, and "
        "oversized manifests, confirming that hostile archives fail safely "
        "within the configured budgets rather than hanging the analyzer."
    )

    # ---------- VII ----------
    section_head("VII. DISCUSSION AND LIMITATIONS")
    body(
        "Permission-only features. The classifier consumes permission vectors; "
        "code-level features would strengthen detection of repackaged "
        "applications at higher analysis cost.",
        first=True,
    )
    body(
        "Obfuscation. Static reachability degrades under heavy obfuscation and "
        "native code; time-budgeted failure is reported transparently rather "
        "than hidden."
    )
    body(
        "Heuristic labels without intelligence. When neither the hash database "
        "nor VirusTotal recognizes a file, the threat label is a calibrated "
        "heuristic; the interface marks its source so users can weight it "
        "accordingly."
    )
    body(
        "Rule curation. Context baselines derive from a 200-application sample; "
        "larger store-scale crawls would tighten category expectations. Uploaded "
        "APKs are processed under random temporary names and deleted after "
        "analysis to limit exposure."
    )
    body(
        "Operational deployment. Experience running CAPRA against side-loaded "
        "applications confirms that free threat-intelligence quotas (four "
        "requests per minute) are adequate for interactive triage because "
        "lookups are cached per file hash; scans beyond quota degrade to the "
        "offline heuristic rather than failing. The definitive classification "
        'scheme proved important in practice: without it, users read "unknown '
        'hash" as a clean verdict, whereas the resolved SUSPECTED_THREAT / '
        "NO_THREAT_DETECTED labels matched user expectations in evaluation "
        "sessions."
    )

    # ---------- VIII ----------
    section_head("VIII. CONCLUSION")
    body(
        "CAPRA demonstrates that privacy risk assessment on Android improves "
        "when threat intelligence, contextual expectations, machine learning, "
        "and bytecode evidence are fused into a calibrated, explainable "
        "continuum instead of a binary verdict. The system achieves 0.954 "
        "ROC-AUC on real data, 94.6% category-detection accuracy, monotonic "
        "risk-ladder separation, and a definitive classification contract in "
        "which no scan is left undecided, delivered as a hardened "
        "multi-front-end tool.",
        first=True,
    )
    body(
        "Future work includes dynamic analysis integration, store-scale "
        "evaluation of category baselines, natural-language explanation of fused "
        "findings, and privacy-preserving collaborative model updates."
    )

    # ---------- REFERENCES ----------
    section_head("REFERENCES")
    refs = [
        "Y. Zhou and X. Jiang, \u201cDissecting Android malware: "
        "Characterization and evolution,\u201d in Proc. IEEE Symp. Security and "
        "Privacy, 2012, pp. 95-109.",
        "D. Arp, M. Spreitzenbarth, M. H\u00fcbner, H. Gascon, and K. Rieck, "
        "\u201cDrebin: Effective and explainable detection of Android malware "
        "in your pocket,\u201d in Proc. NDSS, 2014.",
        "I. Burguera, U. Zurutuza, and S. Nadjm-Tehrani, \u201cCrowdroid: "
        "Behavior-based malware detection system for Android,\u201d in Proc. "
        "ACM SPSM, 2011, pp. 15-26.",
        "K. Allix, T. F. Bissyand\u00e9, J. Klein, and Y. Le Traon, "
        "\u201cAndroZoo: Collecting millions of Android apps for the research "
        "community,\u201d in Proc. IEEE/ACM MSR, 2016, pp. 468-471.",
        "A. H. Lashkari, A. A. A. Ghorbani et al., \u201cToward developing a "
        "systematic approach to generate benchmark Android malware datasets "
        "and classification,\u201d in Proc. IEEE CNS, 2018.",
        "K. W. Y. Au, Y. F. Zhou, Z. Huang, and D. Lie, \u201cPScout: "
        "Analyzing the Android permission specification,\u201d in Proc. ACM "
        "CCS, 2012, pp. 217-228.",
        "A. P. Felt, E. Chin, S. Hanna, D. Song, and D. Wagner, "
        "\u201cAndroid permissions demystified,\u201d in Proc. ACM CCS, 2011, "
        "pp. 627-638.",
        "W. Enck, P. Gilbert, S. Han, V. Tendulkar, B.-G. Chun, L. P. Cox, "
        "J. Jung, P. McDaniel, and A. N. Sheth, \u201cTaintDroid: An "
        "information-flow tracking system for realtime privacy monitoring on "
        "smartphones,\u201d ACM Trans. Comput. Syst., vol. 32, no. 2, 2014.",
        "S. Arzt, S. Rasthofer, C. Fritz, E. Bodden, A. Bartel, J. Klein, "
        "Y. Le Traon, D. Octeau, and P. McDaniel, \u201cFlowDroid: Precise "
        "context, flow, field, object-sensitive and lifecycle-aware taint "
        "analysis for Android apps,\u201d in Proc. ACM PLDI, 2014, pp. 259-269.",
        "VirusTotal, \u201cVirusTotal API v3 documentation,\u201d 2025. "
        "[Online]. Available: https://docs.virustotal.com/reference/overview",
        "Exodus Privacy, \u201cExodus tracker signatures,\u201d GitHub "
        "repository, 2025. [Online]. Available: "
        "https://github.com/Exodus-Privacy/exodus",
        "F. Pedregosa et al., \u201cScikit-learn: Machine learning in "
        "Python,\u201d J. Mach. Learn. Res., vol. 12, pp. 2825-2830, 2011.",
        "L. Breiman, \u201cRandom forests,\u201d Mach. Learn., vol. 45, no. 1, pp. 5-32, 2001.",
        "J. H. Friedman, \u201cGreedy function approximation: A gradient "
        "boosting machine,\u201d Ann. Statist., vol. 29, no. 5, pp. 1189-1232, "
        "2001.",
        "Google LLC, \u201cPermissions on Android,\u201d Android Developers, "
        "2025. [Online]. Available: "
        "https://developer.android.com/guide/topics/permissions/overview",
    ]
    for ref in refs:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_after = Pt(1)
        pf.left_indent = Inches(0.25)
        pf.first_line_indent = Inches(-0.25)
        r = p.add_run(ref)
        r.font.size = Pt(8)

    doc.core_properties.title = PAPER_TITLE
    doc.core_properties.author = AUTHORS
    doc.save(DOCX_OUT)
    print(f"saved: {DOCX_OUT} ({os.path.getsize(DOCX_OUT)} bytes)")


if __name__ == "__main__":
    build_architecture_figure(os.path.join(FIGS, "fig1_architecture.png"))
    build_model_figure(os.path.join(FIGS, "fig2_models.png"))
    build_document()
    print("done — figures in paper/figures/, document paper/CAPRA_IEEE_Paper.docx")
