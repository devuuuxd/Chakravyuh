# Chakravyuh

A local-first security inspector for GitHub repositories built around one simple rule: **information is not authority**.

When you paste a repo URL into Chakravyuh, it pulls the repo into a temporary folder, runs static analysis (Python AST, secret/entropy detection, prompt-injection checks, dependency checks, and optional Semgrep/Opengrep), runs findings through a deterministic policy engine, shows you what it found with triage context, and cleans up the temporary copy afterward.

It works completely fine **without any AI model or API key** - static-only mode is the default.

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

## Environment variables (`.env`)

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

---

## Scripts

```bash
npm run dev      # Start local Vite server with Python firewall middleware
npm run build    # Build frontend bundle into dist/
npm run preview  # Preview built frontend
npm run lint     # TypeScript type check (tsc --noEmit)
```

---

## Project layout

```text
agent/       # Agent orchestration and guarded tool wrappers
firewall/    # Core analyzer, AST checks, entropy, prompt injection, policy, triage, API bridge
public/      # Static assets (favicon)
scripts/     # Benchmark scoring script
src/         # React frontend (App.tsx, TermsPage.tsx, styles)
tests/       # Python and JS test suite
dev.js       # Local Vite server entrypoint
vite.config.ts # API middleware + Vite config
main.py      # Python CLI entrypoint
```

---

## Hosting note

Chakravyuh's backend middleware runs Python (`firewall.api`) and `git clone` server-side, so pure static hosts (like GitHub Pages) can only serve the UI, not the scanner.

If you want to host the full working app publicly, deploy it on a server/container that has **both Node.js and Python** (e.g., **Render**, **Railway**, **Fly.io**, or a small **VPS**), and set any optional env vars in the host's dashboard instead of committing `.env`.

---

## Limitations & honesty check

- Static analysis is never 100% accurate - always review findings against the actual code before acting on them.
- Without Semgrep or an LLM enabled, cross-file taint tracking and non-Python deep coverage (JS/TS, shell) are limited.
- Treat untrusted repositories as data only; don't auto-execute scripts or hooks from scanned repos.

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=devuuuxd/chakravyuh&type=Date)](https://star-history.com/#devuuuxd/chakravyuh&Date)
