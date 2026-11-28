# CAPRA Research Paper (IEEE Conference Format)

`CAPRA_IEEE_Paper.docx` is the generated two-column IEEE-style research paper
(≈6 pages) describing the CAPRA platform — architecture, methodology, and the
real evaluation numbers from `reports/calibration.md` and the trained model
provenance.

## How to generate / regenerate

```bash
# 1. one-time: generator dependencies (python-docx is the only extra;
#    matplotlib + pillow are already project dependencies)
pip install python-docx matplotlib pillow

# 2. regenerate everything (document + both figures) in ~1 second
python paper/generate_paper.py
```

Output:
* `paper/CAPRA_IEEE_Paper.docx` — the paper (open in Microsoft Word)
* `paper/figures/fig1_architecture.png` — system architecture diagram
* `paper/figures/fig2_models.png` — Random Forest vs Gradient Boosting chart

## How to edit the paper

Edit the text in **`paper/generate_paper.py`** (all prose is plain Python
strings; `PAPER_TITLE`, `AUTHORS`, and `AFFILIATION` are constants at the top),
then re-run `python paper/generate_paper.py`. You can also edit the `.docx`
directly in Word — regenerate only if you want the generator to stay the
source of truth.

Before submitting:
1. Put your **full names** (and guide name, if required) in the author block.
2. If the venue mandates the official IEEE template (`IEEEtran.docx` /
   conference Word template), paste the content in — the headings, tables, and
   captions map 1:1.
3. Optionally add a GUI screenshot as an extra figure in Section VI.

## Numbers in the paper

All metrics come from the project itself and are reproducible:
* ML comparison (Table II) — `data/models/permission_model.joblib` metrics block
* Threshold calibration + OOF distribution (Table III) — `reports/calibration.md`
* Context calibration cases (Table IV) and category-detector accuracy —
  `reports/calibration.md`
* Verdict bands and fusion weights — `src/fusion_engine.py`, `data/context_rules.json`
