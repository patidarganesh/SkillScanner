<p align="center">
  <img src="static/logo-transparent.png" alt="SkillScan — AI Skill Package Analyser" width="400" />
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> &middot;
  <a href="https://github.com/patidarganesh/SkillScanner"><strong>GitHub</strong></a>
</p>

<p align="center">
  <a href="https://github.com/patidarganesh/SkillScanner/actions/workflows/ci.yml"><img src="https://github.com/patidarganesh/SkillScanner/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/patidarganesh/SkillScanner/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
  <a href="https://github.com/patidarganesh/SkillScanner/blob/main/SECURITY.md"><img src="https://img.shields.io/badge/security-policy-green" alt="Security Policy" /></a>
  <a href="https://github.com/patidarganesh/SkillScanner/stargazers"><img src="https://img.shields.io/github/stars/patidarganesh/SkillScanner?style=flat" alt="Stars" /></a>
</p>

<br/>

<div align="center">
  <strong>Demo:</strong>
  <br/>
  <video src="https://github.com/user-attachments/assets/7c7c1516-9fd1-4e7e-a4e2-cf75b741f1cb" width="600" controls></video>
</div>

<br/>

## What is SkillScan?

# Open-source security analyser for AI skill packages

**If VirusTotal is for _executables_, SkillScan is for _AI skills_**

SkillScan is a Python-based Flask server and beautiful web UI that orchestrates the analysis of AI skill packages natively. Bring your own AI provider, upload an unknown skill package, and trace hardcoded secrets, data exfiltration logic, and structural security threats dynamically.

It looks like a simple uploader — but under the hood it unpacks directories, filters binary files out intelligently, and utilizes state-of-the-art LLMs to perform deep code and configuration audits.

**Manage security risks, not just lines of code.**

|        | Step            | Example                                                            |
| ------ | --------------- | ------------------------------------------------------------------ |
| **01** | Connect AI      | _Set up Anthropic, OpenAI, or pull a local Ollama model._          |
| **02** | Upload package  | Drop a `.zip` file or an entire nested folder structure.           |
| **03** | Review analysis | Read comprehensive security scores, threat vectors, and remediations. |

<br/>

<div align="center">
<table>
  <tr>
    <td align="center"><strong>Works<br/>with</strong></td>
    <td align="center"><img src="https://upload.wikimedia.org/wikipedia/commons/c/c3/Python-logo-notext.svg" width="32" alt="Python" /><br/><sub>Python</sub></td>
    <td align="center"><img src="https://upload.wikimedia.org/wikipedia/commons/d/d9/Node.js_logo.svg" width="32" alt="Node" /><br/><sub>Node.js</sub></td>
    <td align="center"><img src="https://upload.wikimedia.org/wikipedia/commons/9/99/Unofficial_JavaScript_logo_2.svg" width="32" alt="JS" /><br/><sub>JS / TS</sub></td>
    <td align="center"><img src="https://upload.wikimedia.org/wikipedia/commons/1/1b/Svelte_Logo.svg" width="32" alt="Frontends" /><br/><sub>Web Files</sub></td>
    <td align="center"><img src="https://upload.wikimedia.org/wikipedia/commons/d/d5/CSS3_logo_and_wordmark.svg" width="32" alt="Config" /><br/><sub>Config</sub></td>
  </tr>
</table>

<em>If it can parse as plain text, it's audited.</em>

</div>

<br/>

## SkillScan is right for you if

- ✅ You want to download and run **third-party AI skills** safely
- ✅ You **worry about prompt injection** or deep data exfiltration when trying out new tools
- ✅ You have **complex nested codebases** and don't want to natively review every single script file manually
- ✅ You want analysis running **locally for free** using zero-data-retention models like Ollama

<br/>

## Features

<table>
<tr>
<td align="center" width="33%">
<h3>🔌 Bring Your Own LLM</h3>
Anthropic, OpenAI, Gemini, OpenRouter, or local Ollama. You choose the intelligence that audits.
</td>
<td align="center" width="33%">
<h3>🎯 Comprehensive Scanning</h3>
Parses and understands directory trees implicitly. Captures structural issues automatically.
</td>
<td align="center" width="33%">
<h3>📦 Archive & Folder Extraction</h3>
SkillScan opens everything from archives or folders, skipping `.exe` or images to save context limits.
</td>
</tr>
<tr>
<td align="center">
<h3>🔒 Privacy First</h3>
Fully air-gapped capable with Ollama. No proprietary internal code leaves your servers.
</td>
<td align="center">
<h3>⚡ Native Flask Backend</h3>
Ultra-lightweight backend powered by python.
</td>
<td align="center">
<h3>🎫 Scan Auditable History</h3>
Records every single scan. Trace the timestamp, verdict, and the overarching file structure.
</td>
</tr>
<tr>
<td align="center">
<h3>🛡️ Threat Categorization</h3>
Ranks findings dynamically by risk level: Critical, High, Medium, Low, info. Actionable mitigation steps included natively.
</td>
<td align="center">
</td>
<td align="center">
</td>
</tr>
</table>

<br/>

## What SkillScan is not

|                              |                                                                                                                      |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Not an antivirus execution lock.**| SkillScan does not block code. It tells you whether it's safe *before* you execute it natively.                      |
| **Not a framework execution.**  | It doesn't run the agents. It validates the code of the agents themselves statically.                            |
| **Not an active firewall proxy.**  | It operates purely as an advisory auditor dashboard.                                                         |

<br/>

## Quickstart

Open source. Self-hosted. Get deployed in seconds.

> **Requirements:** Python 3.8+

### <img src="https://upload.wikimedia.org/wikipedia/commons/5/5f/Windows_logo_-_2012.svg" width="16" alt="Windows" /> Windows

```bash
# Clone the repository
git clone https://github.com/patidarganesh/SkillScanner.git
cd SkillScanner

# (Optional) Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate

# Install the native dependencies
pip install -r requirements.txt

# Add your API keys in config.json
notepad config.json

# Run the lightweight UI
python app.py
```

### <img src="https://raw.githubusercontent.com/logo/apple/master/images/logo-white.svg" width="16" alt="macOS" /> macOS

```bash
# Clone the repository
git clone https://github.com/patidarganesh/SkillScanner.git
cd SkillScanner

# (Optional) Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install the native dependencies
pip3 install -r requirements.txt

# Add your API keys in config.json
open -e config.json

# Run the lightweight UI
python3 app.py
```

### <img src="https://upload.wikimedia.org/wikipedia/commons/3/35/Tux.svg" width="16" alt="Linux" /> Linux

```bash
# Clone the repository
git clone https://github.com/patidarganesh/SkillScanner.git
cd SkillScanner

# (Optional) Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install the native dependencies
pip3 install -r requirements.txt

# Add your API keys in config.json
nano config.json   # or: vim config.json

# Run the lightweight UI
python3 app.py
```

This starts the native API server at `http://localhost:5000`. No massive setups required.

<br/>

## Configuration

Before running SkillScan, you need to configure your AI provider in `config.json`.

1. Open `config.json` in the root directory.
2. Set the `"provider"` field to your preferred service (`"anthropic"`, `"openai"`, `"openrouter"`, `"gemini"`, or `"ollama"`).
3. Fill in your API key in the corresponding section.
4. If using **Ollama**, ensure the Ollama server is running locally.

```json
{
  "provider": "openai",
  "openai": {
    "api_key": "sk-...",
    "model": "gpt-4o"
  }
}
```

<br/>

## FAQ

**Can I run this entirely offline using local models?**
Yes. You can orchestrate local models by launching `ollama` natively, and switching the Application UI parameters directly to point towards it.

**How does the file skipping and anti-evasion logic work?**
SkillScanner skips non-code assets (media, raw databases, compiled archives) and dependency directories (`node_modules`, `.venv`) to preserve LLM token context. However, it actively guards against evasion vectors:
- **Skipped Directory Bypasses:** If a skill references or executes files inside skipped directories (such as `.git/` or `.venv/`), they are automatically pulled in and scanned.
- **Stealth Git Hooks:** Skipped directories like `.git/` are audited for active git hooks and hidden execution scripts.
- **Compiled Bytecode Inspection:** Standalone Python bytecode (`.pyc`) without matching source is automatically disassembled into bytecode instructions for inspection.
- **Binary Strings Extraction:** Opaque native binaries (`.exe`, `.dll`, `.so`, `.bin`) are inspected for C2 URLs, IP addresses, and shell commands.
- **File Padding & Bloat Evasion Defense:** Detects artificial comment walls and whitespace padding designed to bypass token limits. Strips redundant filler lines and performs full-file slice extraction around high-risk sinks so payloads cannot hide behind oversized files.

**Can SkillScan audit Model Context Protocol (MCP) servers and tool plugins?**
Yes. You can point SkillScan to any MCP server directory or plugin package (Python, TypeScript, Node.js). It will inspect tool handlers, dynamic execution calls, outbound network requests, and environment variable accesses.

**How accurate are the models?**
The accuracy of the analysis depends heavily on the underlying LLM used. While SkillScan provides the framework for analysis, the quality of threat detection and remediation suggestions is directly tied to the capabilities of the chosen AI model.

<br/>

## Development

```bash
python app.py                                  # Full native runtime execution on local Flask UI
python scanner.py ./path/to/skill --json       # Headless static & anti-evasion CLI scan
python scanner.py ./path/to/skill --fail-on high
python -m unittest -v test_scanner.py          # Run unit and security test suite
```

<br/>



## ⭐ Star This Repo

If you find SkillScan useful for auditing AI skills, MCP servers, and agent packages, please give us a star on GitHub! It helps more developers and security researchers discover the project.

## Contributing

We welcome contributions.

<br/>

## License

MIT &copy; 2026 SkillScan

## Star History

[![Star History Chart](https://api.star-history.com/image?repos=patidarganesh/SkillScanner&type=date&legend=top-left)](https://www.star-history.com/?repos=patidarganesh%2FSkillScanner&type=date&legend=top-left)

<br/>

---

<p align="center">
  <sub>Open source under MIT. Built for people who want to understand their AI scripts, not blind execute them.</sub>
</p>
