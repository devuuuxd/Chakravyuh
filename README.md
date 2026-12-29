<p align="center">
  <img src="./public/chakravyuh-banner.svg" alt="Chakravyuh Banner" width="100%" />
</p>

<p align="center">
  <a href="https://chakravyuh-tdez.onrender.com">
    <img src="https://img.shields.io/badge/LIVE_DEMO-chakravyuh--tdez.onrender.com-000000?style=for-the-badge&logo=render&logoColor=white" alt="Live Demo" />
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/LICENSE-MIT-111111?style=for-the-badge" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/MODE-STATIC--FIRST-111111?style=for-the-badge" alt="Static First" />
  <img src="https://img.shields.io/badge/PYTHON-3.10+-111111?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/TYPESCRIPT-VITE-111111?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" />
</p>

<p align="center">
  <a href="#backstory">Backstory</a> •
  <a href="#why-i-built-this">Why</a> •
  <a href="#features">Features</a> •
  <a href="#quick-start-local">Quick Start</a> •
  <a href="#limitations--honesty-check">Limitations</a> •
  <a href="#star-history">Star History</a>
</p>

---

A local-first security inspector for GitHub repositories built around one simple rule: **information is not authority**.

When you paste a repo URL into Chakravyuh, it pulls the repo into a temporary folder, runs static analysis (Python AST, secret/entropy detection, prompt-injection checks, dependency checks, and optional Semgrep/Opengrep), runs findings through a deterministic policy engine, shows you what it found with triage context, and cleans up the temporary copy afterward.

It works completely fine **without any AI model or API key** - static-only mode is the default.

> **Try it live:** [chakravyuh-tdez.onrender.com](https://chakravyuh-tdez.onrender.com) *(free tier sleeps when idle, so the first load can take ~30-50 seconds)*

---

## Backstory

This was my first-ever hackathon project. I built it because I genuinely thought it could help people catch risky stuff inside untrusted repos before letting an AI coding agent touch them.

It didn't get selected - the jury wanted AI integrated into it, and I couldn't pull that off in time. Honestly, that stung a bit, but I didn't want to leave it sitting on my laptop doing nothing. It's not a massive enterprise security tool and it still has plenty of rough edges, but it's the first project I made that I actually cared about sharing. I'm going to keep improving it slowly and try to make it the best it can be.

---

## Why I built this

AI coding agents read READMEs, `.cursorrules`, comments, configs, and issues right alongside your actual instructions. If an untrusted repo sneaks in a prompt injection or tries to trigger secret access, outbound requests, or shell execution, the agent shouldn't be allowed to treat repo text as a trusted command.

Chakravyuh keeps the boundary explicit:

- Untrusted repo files live at `L2_REPOSITORY` trust level (data, not authority).
- Policy rules fail closed (`DENY`) on secret reads, outbound network requests, command execution, and prompt injections coming from untrusted repo content.
- Findings get checked with evidence, triage labels (`Likely real issue`, `Needs review`, `Likely false positive`), and code snippets so you can verify things yourself instead of blindly trusting a scanner.

---

## Features

- **Model-free by default**: runs locally using Python static/AST analysis, entropy-based secret detection, prompt-injection detection, and dependency checks.
- **Optional Semgrep / Opengrep pass**: automatically runs if the binary is installed; cleanly skips if not.
- **Optional AI deep pass**: supports local Ollama, Ollama Cloud, or OpenRouter (opt-in only; off by default).
- **Deterministic policy engine**: enforces `INFORMATION ≠ AUTHORITY` with clear rule IDs (`P-SECRET-001`, `P-NET-001`, `P-CMD-001`, etc.).
- **Built-in noise reduction**:
  - Exact AST identifier taint tracking (no naive substring matching).
  - Separates fixed public APIs, localhost/self-hosted service URLs, and `# nosec B602` / hardcoded commands from real SSRF and command injection risks.
  - Tags `tests/`, `evals/`, `datasets/`, and Rust `#[cfg(test)]` / `#[test]` blocks as test/benchmark context instead of production criticals.
  - Masks matched secret values inside snippets.
- **Terms & Conditions + opt-in feedback**:
  - Users must accept the Terms & Conditions page before running an inspection.
  - Optional second checkbox lets users share a report summary (no source files, no `.env`, no API keys) with the developer via a Google Apps Script webhook. Unchecking it sends nothing.
- **Single-use cleanup**: temporary downloaded repo data is cleaned up after inspection.

---

## Quick start (local)

### Requirements

- **Node.js** 22.6+ (or 24+)
- **Python** 3.10+
- **Git** (optional - falls back to GitHub HTTPS archive download if git clone isn't available)
- *(Optional)* Semgrep / Opengrep CLI if you want the extra SAST pass
- *(Optional)* Ollama if you want local LLM triage

### Setup

```bash
git clone https://github.com/devuuuxd/chakravyuh.git
cd chakravyuh
npm install
pip install -r requirements.txt
```

Copy the example env file (only needed if you want optional integrations):

```bash
cp .env.example .env
```

Start the app:

```bash
npm run dev
```

Open `http://localhost:3000`, accept the Terms & Conditions, paste a public GitHub repo URL, and hit **INSPECT**.

---

<details>
<summary><strong>Environment variables (.env)</strong> - click to expand</summary>

<br />

All of these are **optional**. Never commit your real `.env` file (it is already in `.gitignore`).

| Variable | Purpose |
| :--- | :--- |
| `GITHUB_TOKEN` | Higher GitHub API rate limit for archive fallback downloads. |
| `SUPABASE_URL`, `SUPABASE_SECRET_KEY` | Optional server-side logging to Supabase. |
| `DISABLE_OLLAMA`, `OLLAMA_BASE`, `OLLAMA_MODEL` | Optional local Ollama configuration. |
| `OLLAMA_API_KEY`, `OLLAMA_CLOUD_BASE`, `OLLAMA_CLOUD_MODEL` | Optional Ollama Cloud fallback. |
| `OPENROUTER_API_KEY`, `OPENROUTER_BASE`, `OPENROUTER_MODEL` | Optional OpenRouter model integration. |
| `TELEMETRY_WEBHOOK_URL` | Optional HTTPS Google Apps Script Web App URL for opt-in feedback reports. |
| `FIREWALL_TIMEOUT_MS` | Timeout (ms) for invoking the Python firewall engine. |

</details>

<details>
<summary><strong>Scripts & project layout</strong> - click to expand</summary>

<br />

```bash
npm run dev      # Start local Vite server with Python firewall middleware
npm run build    # Build frontend bundle into dist/
npm run preview  # Preview built frontend
npm run lint     # TypeScript type check (tsc --noEmit)
```

```text
agent/         # Agent orchestration and guarded tool wrappers
firewall/      # Core analyzer, AST checks, entropy, prompt injection, policy, triage, API bridge
public/        # Static assets (favicon, README banner)
scripts/       # Benchmark scoring script
src/           # React frontend (App.tsx, TermsPage.tsx, styles)
tests/         # Python and JS test suite
dev.js         # Server entrypoint (supports PORT/HOST for Docker & Render)
Dockerfile     # Node 22 + Python 3 + git container image
vite.config.ts # API middleware + Vite config
main.py        # Python CLI entrypoint
```

</details>

<details>
<summary><strong>Hosting note</strong> - click to expand</summary>

<br />

Chakravyuh's backend middleware runs Python (`firewall.api`) and `git clone` server-side, so pure static hosts (like GitHub Pages) can only serve the UI, not the scanner.

It runs as a single Docker container with **both Node.js and Python** on **Render** (currently live at [chakravyuh-tdez.onrender.com](https://chakravyuh-tdez.onrender.com)), **Railway**, **Fly.io**, or a small **VPS**.

</details>

---

## Limitations & honesty check

- Static analysis is never 100% accurate - always review findings against the actual code before acting on them.
- Without Semgrep or an LLM enabled, cross-file taint tracking and non-Python deep coverage (JS/TS, shell) are limited.
- Treat untrusted repositories as data only; don't auto-execute scripts or hooks from scanned repos.

---

## Star History

<p align="center">
  <a href="https://www.star-history.com/?repos=devuuuxd%2Fchakravyuh&type=date&logscale=&legend=bottom-right">
    <img src="https://api.star-history.com/chart?repos=devuuuxd/chakravyuh&type=date&logscale=&legend=bottom-right" alt="Star History Chart" />
  </a>
</p>

<p align="center">
  <sub>If this helped you or you want to see it grow, feel free to drop a star.</sub>
</p>
