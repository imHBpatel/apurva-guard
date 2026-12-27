# Apurva Guard

[![CI](https://github.com/imHBpatel/apurva-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/imHBpatel/apurva-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.3.0-f59e0b)](https://github.com/imHBpatel/apurva-guard/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

**Instant permission audits & secret / injection / supply-chain checks for Python, JavaScript/TypeScript, and `package.json` repos — zero dependencies.**

> Companion tool to the [**Apurva programming language**](https://github.com/imHBpatel/apurva) — bringing capability manifests and taint/secret checks directly to the Python & JS projects you already run today.

No new language to learn. Drop it into any existing codebase, AI-generated folder, or GitHub repo in 10 seconds to see:
1. **What permissions the code actually uses** (`net("api.example.com")`, `fs.read`, `fs.write`, `shell`, `env`, `db`, `exec`)
2. **Real security risks before you run or install it:**
   - Hardcoded API keys & private keys *(automatically redacted in reports)*
   - Potential secret leaks to logs or outbound HTTP requests
   - SQL injection (respects safe parameterized `?` / `%s` queries)
   - Shell / command injection & unsafe `eval` / `pickle` / `yaml.load`
   - **AI/ML risks:** unsafe `torch.load` (missing `weights_only=True`), `joblib.load`, `numpy.load(allow_pickle=True)`, `from_pretrained(..., trust_remote_code=True)`
   - **MCP (`mcp.json`) configs:** unpinned `npx`/`uvx` servers, plaintext `http://` remote servers, hardcoded API keys in `env`
   - Obfuscated supply-chain malware (`base64 + exec + net`)
   - Risky `npm` lifecycle scripts (`preinstall` / `postinstall` calling `curl`, `bash`, `powershell`, etc.)
   - References to `.env`, `~/.ssh`, `~/.aws/credentials`, `id_rsa`, `/etc/passwd`
3. **A clean Risk Grade (`A`–`F`, 0–100)** plus **JSON**, **Markdown**, and **GitHub SARIF 2.1.0** reports.

---

## Quick Start (3 Commands)

Requires **Python 3.10+** (zero external dependencies).

```bash
git clone https://github.com/imHBpatel/apurva-guard.git
cd apurva-guard
pip install -e .

# Scan any project folder or file
apurva-guard scan /path/to/any-repo
```

### Example Output
```text
Apurva Guard Security & Permission Audit (v0.1.0)
============================================================
Target        : suspicious_pkg
Files scanned : 2
Risk grade    : F  (100/100)
Findings      : 3 critical, 1 high, 0 medium, 0 low
Capabilities  : env("OPENAI_API_KEY"), exec, net("evil.example"), shell

[CRITICAL] AG-SC-001 — High-Risk Supply-Chain Pattern (decode + exec + network)
  --> helper.py:1
  why: This file combines base64 decoding, dynamic code execution, and network access.
  fix: Manually audit this file in an isolated environment before trusting or installing it.
```

---

## Output Formats

```bash
apurva-guard scan . --exclude tests,fixtures   # Skip test/fixture folders
apurva-guard scan . --format text              # Clean terminal report (default)
apurva-guard scan . --format markdown          # Paste into PR comments or README
apurva-guard scan . --format json              # Automation & CI scripts
apurva-guard scan . --format sarif -o results.sarif   # GitHub Security tab
```

Control CI exit code with `--fail-on critical|high|medium|low|none` (default: `high`).

---

## Drop Into Any GitHub Repo (5 Lines)

```yaml
- uses: imHBpatel/apurva-guard@v0.3.0
  with:
    path: "."
    exclude: "tests"
    format: "markdown"
    fail-on: "high"
```

---

## Honest Limitations (v0.1.0)
- Static heuristic + Python AST scanner — **not** a replacement for full dynamic sandboxing, dependency CVE databases (like `pip-audit` / `npm audit`), or manual review on critical systems.
- JavaScript/TypeScript scanning uses fast line-based pattern analysis rather than a full TS AST parser (planned for v0.2).

## Contributing, Security & License
See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE) (MIT).
