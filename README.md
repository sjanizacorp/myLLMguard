<div align="center">

# myLLMguard

**100% Local · Zero-Execution Security Workbench & Static Analyzer for Local LLM Artifacts**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3b82f6.svg)](#installation)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-0ea5e9.svg)](#installation)
[![Zero Execution](https://img.shields.io/badge/Analysis-100%25%20Static%20%C2%B7%20Offline-10b981.svg)](#why-myllmguard)

*Inspect GGUF files, SafeTensors, PyTorch checkpoints, Jinja2 chat templates, Hugging Face `trust_remote_code` scripts, LoRA adapters, and Ollama `Modelfile`s **before** you load them.*

**Author:** Shahryar Jahangir · **Company:** Aniza Inc.

</div>

---

## Why myLLMguard?

Open-source and local LLM model repositories are often treated like inert data files, but modern model formats ship executable templates, deserialization bytecode, custom Python scripts, and hidden prompt-injection surfaces. **myLLMguard** gives local LLM developers, AI security engineers, and ML Ops teams a single pre-flight security gate—running **100% locally with zero third-party dependencies** and **never executing weights, Python scripts, or Jinja2 templates**.

### Complete 7-Domain Threat Coverage

| Domain | Artifacts Scanned | Threats Detected |
| :--- | :--- | :--- |
| **1. Jinja2 Chat Templates** | `tokenizer_config.json`, `*.jinja`, GGUF `tokenizer.chat_template`, Ollama `TEMPLATE` | SSTI / Python object-graph escapes (`__class__`, `__subclasses__`, `__globals__`, `cycler`/`lipsum`, `self._TemplateReference__context`, `\|map('attr', ...)`, `include`/`import`/`extends`), DoS loops & string-multiplication bombs, covert prompt poisoning, hardcoded `<tool_call>` payloads, invisible Unicode smuggling (Tag block `U+E0000–U+E007F`, Variation Selectors `U+FE00–U+FE0F` / `U+E0100–U+E01EF`, zero-width, BiDi overrides), conditional backdoor triggers, and role spoofing |
| **2. Serialization & Deserialization RCE** | `.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.joblib`, `.npy`, `.npz`, `.h5`, `.keras`, `.onnx`, `.zip` | Pure-static `pickletools` opcode analysis (`GLOBAL`/`STACK_GLOBAL`/`REDUCE` -> `os`, `subprocess`, `eval`, `exec`, `socket`, `ctypes`, etc.), `EXT1`/`EXT2`/`EXT4` extension opcodes, nested pickle-in-bytes, `getattr`/base64 evasion, NumPy `object` dtype, Keras `Lambda` & dangerous `module` layers, ONNX external tensor path traversal, Zip-Bomb ratio checks, and Archive Zip-Slip (`../`, UNC, null bytes) |
| **3. `trust_remote_code`, Python AST & YAML** | `config.json` (`auto_map`, `custom_pipelines`), bundled `*.py`, `*.yaml`/`*.yml` | Flags `auto_map` remote execution triggers, inspects bundled Python ASTs for shell execution, network exfiltration, reflective evasion (`getattr`/`__builtins__`), secret env-var harvesting, sensitive file reads (`~/.ssh`, `~/.aws`, `.env`), and `base64`/`zlib`/`marshal` obfuscation; scans YAML configs for `!!python/object` RCE tags and leaked credentials (`hf_`, `sk-`, `AKIA`, `ghp_`, PEM keys) |
| **4. Local Packaging Formats** | `.gguf`, `.safetensors`, `Modelfile` | Streaming GGUF header/version/tensor-offset bounds validation, duplicate KV key detection, vocab Tag-block smuggling & embedded template extraction; SafeTensors header DoS, duplicate JSON keys, dtype/shape byte-size & offset overlap checks, and `__metadata__` scanning; Ollama `Modelfile` `SYSTEM`/`TEMPLATE` poisoning, exfil URLs, and unsafe `FROM`/`ADAPTER` paths/URIs |
| **5. LoRA / PEFT Adapters** | `adapter_config.json`, `adapter_model.bin`, `adapter_model.safetensors` | Legacy pickle-backed adapter warnings + opcode scanning, suspicious `base_model_name_or_path`, untrusted `auto_mapping.parent_library`, and ReDoS `target_modules` regex checks |
| **6. Tokenizer, Model Card & Directory Hygiene** | `tokenizer.json`, `special_tokens_map.json`, `README.md`, model directories | Special-token homoglyph/invisible-char/variation-selector spoofing, ReDoS regex patterns in `tokenizer.json`, hidden HTML comments, active HTML/hidden CSS (`<script>`, `display:none`, `opacity:0`), YAML frontmatter RCE/secrets & tracking beacons in `README.md`, unexpected executables, disguised ELF/Mach-O/PE binaries, bundled credential files (`.env`, `id_rsa`), and escaping symlinks |
| **7. Supply-Chain Governance** | All scanned chat templates & repos | Canonical Known-Good SHA-256 Registry (Llama-3, ChatML, Mistral v0.2/v0.3, Gemma, Qwen, DeepSeek Chat/R1, Phi-3/4, Command-R/Aya), custom allowlist pinning, deterministic `0–100` Risk Score, OWASP LLM Top 10 & CWE mapping, secret leak scanning (`MLG-SEC-001`), and SARIF `partialFingerprints` |

---

## Key Capabilities

- **Instant Scan Workbench (Modern Web UI):** Clean Light Mode default + true-obsidian Dark Mode toggle, 100% offline. Upload files/folders, scan local disk paths directly (streaming GGUF/SafeTensors headers without copying gigabytes of weights), paste snippets, or scan remote Hugging Face repos before downloading—with a **live determinate progress bar** (`0% → 100%`, file counter) and a scrolling **Live Security Checks** window showing each individual security check executing in real time (with silent terminal logs by default and `<10 ms` report finalization even on large 30 KB chat templates).
- **Pre-Download Hugging Face Hub Scanning (`hf://org/repo`):** Inspect remote Hugging Face repositories *before* downloading multi-gigabyte weights—fetches only configs, chat templates, Python scripts, and READMEs, peeks `.gguf`/`.safetensors` headers via HTTP `Range` requests (first 256 KiB), and warns on legacy pickle `.bin`/`.pt` weights.
- **Local Model Auto-Discovery & Per-Model Grouping:** Automatically detects installed local model stores (`~/.ollama/models`, `~/.cache/huggingface/hub`, LM Studio) with one-click scan chips, resolves Ollama `sha256-...` blobs back to human-readable model names (`llama3.2:latest`, `qwen2.5:7b`) with their associated SHA file, and groups multi-model scans into collapsible per-model cards.
- **Model Identity & Clear Inline Explanations:** Every scan displays a prominent **Model Under Test** banner (model name, architecture/format, associated SHA file/SHA-256, source type, size, and path) alongside readable **Finding Cards** explaining *Why This Matters*, *How To Fix*, and exact *Evidence* right on the screen.
- **One-Click Remediation with Automatic Backup:** Fix detected issues in one click (strip invisible Unicode smuggling, replace poisoned chat templates, disable `trust_remote_code`/`auto_map`, sanitize `Modelfile`s, or quarantine dangerous pickle binaries)—with an optional **Backup model before making any changes** checkbox enabled by default, automatic post-fix re-scanning, and built-in protection refusing in-place mutation of content-addressed Ollama `sha256-*` blobs.
- **Hardened Static Engines & Localhost Security:**
  - *Pickle VM Stack/Memo Simulation + Safe ML Allowlist:* Tracks `PUT`/`MEMOIZE`/`BINGET` + `STACK_GLOBAL`, flags non-allowlisted callables, and fails closed on opcode-cap padding evasion.
  - *Jinja2 Anti-Obfuscation:* Detects dynamic `|attr(...)` chains, string-concatenation/hex/Unicode/reverse bypasses, subscripted gadgets, and deeply nested loop DoS.
  - *CSRF & DNS-Rebinding Protection:* `myllmguard serve` enforces strict `Host`/`Origin`/`Sec-Fetch-Site` validation and a per-launch `X-MyLLMguard-Token` CSRF header on all write/scan API calls.
- **Deep Inspector Suite:**
  - *Chat Template Inspector:* Line-numbered threat highlighting, **Reveal Invisible Unicode** toggle with decoded Tag-block payloads, AST/token summary, and **Canonical Diff** against official templates.
  - *Pickle Opcode Disassembler:* Pure-static byte-offset disassembly with *Suspicious Opcodes Only* vs *Full Disassembly* toggle.
  - *GGUF & SafeTensors Structure Inspector:* Header validity, KV metadata tables, tensor offset bounds, and one-click jump from embedded GGUF chat templates straight into the Template Inspector.
- **Built-in Demo Lab (Sample Tests):** 8 realistic malicious local-LLM fixtures + 3 clean benign models runnable in memory (separate from your local models), plus a **Full Verification Suite** matrix (`11/11 Verified · 0 False Positives`).
- **Allowlist, Policy Engine & Scan History:** Switch between `Strict Production`, `Balanced Local Dev`, and `Audit Only` presets with live verdict re-evaluation, pin custom template SHA-256 hashes, manage scoped rule suppressions, and compare any two historical scans side-by-side.
- **Audit-Ready Exports & Safe Template Sanitizer:** Export **SARIF 2.1.0** (GitHub Code Scanning), **Structured JSON**, and **Executive Markdown** reports, copy prioritized remediation snippets, and strip invisible Unicode payloads from chat templates in one click.

---

## Installation

**Requirements:** Python 3.9 or higher. Zero third-party dependencies.

### Option 1: Install from PyPI with `pip` (Recommended)

```bash
pip install myllmguard
```

Upgrade to the latest version:

```bash
pip install --upgrade myllmguard
```

### Option 2: Install or Run with `uv` / `uvx`

Install globally as a CLI tool (available in every terminal):

```bash
uv tool install myllmguard
```

Or run immediately with zero installation:

```bash
uvx myllmguard serve
```

Install inside an active virtual environment:

```bash
uv pip install myllmguard
```

### Option 3: Install directly from GitHub Releases

```bash
pip3 install https://github.com/sjanizacorp/myLLMguard/releases/download/v0.3.0/myllmguard-0.3.0-py3-none-any.whl
```

---

## Quick Start

### 1. Launch the Local Web Workbench

```bash
myllmguard serve
```

Open **http://127.0.0.1:8765** in your browser. Custom host/port options:

```bash
myllmguard serve --host 127.0.0.1 --port 8765
```

### 2. Scan Models from the CLI

```bash
# Scan a remote Hugging Face repository BEFORE downloading weights (configs + HTTP Range header peeks only)
myllmguard scan hf://Qwen/Qwen2.5-7B-Instruct

# Scan a local Hugging Face model directory or single GGUF / Modelfile
myllmguard scan /path/to/local-model

# Enforce Strict Production policy and export SARIF 2.1.0 for GitHub Code Scanning
myllmguard scan /path/to/local-model \
  --policy "Strict Production" \
  --format sarif \
  --output myllmguard.sarif.json

# Export Executive Markdown or JSON
myllmguard scan /path/to/local-model --format markdown --output security-report.md
myllmguard scan /path/to/local-model --format json --output report.json
```

**Deterministic CI Exit Codes:**
- `0` — `PASS`
- `1` — `WARN`
- `2` — `FAIL` (policy gate blocked)
- `3` — Error (e.g., invalid path or arguments)

### 3. Manage the Chat Template SHA-256 Allowlist

```bash
# List canonical and custom allowlisted chat templates
myllmguard allowlist list

# Verify a tokenizer_config.json or .jinja file against the registry
myllmguard allowlist verify /path/to/tokenizer_config.json

# Pin a trusted custom chat template
myllmguard allowlist add /path/to/custom_template.jinja \
  --name "Internal-ChatML-v1" \
  --family "ChatML" \
  --note "Audited by security team"
```

### 4. Use as a Python Library

```python
from myllmguard import scan_path, scan_text

result = scan_path("/path/to/local-model")
print(result.verdict, result.risk_score, len(result.findings))

for finding in result.findings:
    print(f"[{finding.severity}] {finding.rule_id} {finding.title} ({finding.location})")
```

### 5. GitHub Actions CI Integration

```yaml
name: myLLMguard Model Security Gate
on: [push, pull_request]

jobs:
  model-security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install myLLMguard
        run: pip install myllmguard
      - name: Scan Local Model Artifacts
        run: myllmguard scan ./models --policy "Strict Production" --format sarif --output myllmguard.sarif.json
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: myllmguard.sarif.json
```

---

## Author, License & Disclaimer

- **Author:** Shahryar Jahangir
- **Company:** Aniza Inc.
- **License:** [MIT License](LICENSE)

> **Disclaimer (No Warranty / No Liability):**
> `myLLMguard` is free to use under the MIT License and is provided **"AS IS"**, without warranty, guarantee, or condition of any kind, express or implied—including but not limited to merchantability, fitness for a particular purpose, or complete detection of all security threats. Static analysis reduces risk but cannot guarantee that an untrusted model artifact is completely safe. In no event shall **Shahryar Jahangir** or **Aniza Inc.** be held liable for any claim, damages, data loss, or other liability arising from the use of this software.
