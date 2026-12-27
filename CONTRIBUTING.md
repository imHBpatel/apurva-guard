# Contributing to Apurva Guard

Thank you for helping make **Apurva Guard** sharper, faster, and lower in false positives!

## Local Setup

```bash
git clone https://github.com/imHBpatel/apurva-guard.git
cd apurva-guard
pip install -e .
python -m unittest discover -s tests -v
apurva-guard scan . --exclude tests --fail-on high
```

## Rule Design Standards
- **Low false positives first:** Every new rule must include both a **true-positive test** and a **safe/benign test** so real projects aren't flooded with noise.
- **Never leak secrets:** Any secret scanner rule must redact matched tokens in `Finding.snippet` and `Finding.message`.
- **Actionable fixes:** Every finding must explain *why* it matters and *how* to fix it in plain English.
- **Zero external dependencies:** Keep `apurva_guard/` pure Python 3.10+ stdlib.
