# Bug Bounty Multi-Agent System (Overseer/Hunter)
<img width="1365" height="727" src="https://github.com/user-attachments/assets/e18b7aa3-6b62-409f-a4a2-94dbc7cf8e72" />

You can also find the complete setup guide, step-by-step instructions, and an introduction to the project at the following link (recommended for setup):

[salehtaheriorg.github.io/Nothing](https://salehtaheriorg.github.io/Nothing)



A multi-agent system for automating recon and vulnerability hunting in
**authorized** bug bounty programs, shipped with a full web-based management
dashboard. It is built around one non-negotiable principle:

> [!IMPORTANT]
> **Scope enforcement lives in strict code, not in the prompt.**
> The LLM never calls a subprocess directly and can never bypass `scope.json`.

The system's supplementary "planning" layer (`Overseer.plan_next_steps`,
template suggestions, and Template Forge) uses **Gemini Flash**. Get a free
key from [Google AI Studio](https://aistudio.google.com/apikey) (no credit
card required) and set it in `GEMINI_API_KEY`. The default model is
`gemini-3.7-flash` (a specific, pinned model ID, not a "-latest" alias that
can change silently). If you want to switch models later, just set
`GEMINI_MODEL`; no code changes are needed.

### Quick install

```bash
pip install -r requirements.txt
playwright install chromium   # optional, for real XSS confirmation

# Recon tools and nuclei (require Go)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# It is fine if the Python `httpx` package is also installed inside your venv;
# ReconHunter automatically detects the ProjectDiscovery version and prefers
# ~/go/bin/httpx. For a custom path:
# export PROJECTDISCOVERY_HTTPX=/path/to/projectdiscovery/httpx
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

### Getting started (two ways)

**Option 1: Web dashboard (recommended, everything from the browser):**

```bash
cd dashboard
python app.py
# Browser: http://127.0.0.1:5000
```

From the dashboard you can add domains, set API keys, toggle hunters on/off,
and press the "Start scan" button. No manual editing of JSON files is needed.

**Option 2: Command line (CLI):**

```bash
cp config/scope.example.json config/scope.json       # fill in with the program's real scope
cp config/auth.example.json config/auth.json          # optional, for IDOR testing
cp config/settings.example.json config/settings.json  # request rate
export GEMINI_API_KEY=...
python main.py
```

For the complete step-by-step guide (from zero to hero, covering every
dashboard section), open the bundled `index.html` in this folder or use the
online guide linked at the top of this README.

### Current status

| Component | Status |
|---|---|
| ScopeGuard + tests | ✅ Complete and tested |
| TaskStore / FindingsStore / RunsStore (SQLite) | ✅ Complete |
| RateLimiter | ✅ Complete |
| ReconHunter (subfinder→httpx→katana) | ✅ Complete |
| IDORHunter (broken access control + cross-account) | ✅ Complete |
| XSSHunter (reflection + headless-browser confirmation) | ✅ Complete |
| NucleiHunter (generic CVE/misconfig templates) | ✅ Complete |
| TakeoverHunter (dangling CNAME / subdomain takeover) | ✅ Complete |
| SecretsHunter (hardcoded API keys/tokens in JS, etc.) | ✅ Complete |
| **CorsRedirectHunter (CORS misconfig + Open Redirect)** | ✅ Complete: runs on the same param_urls used by IDOR/XSS |
| **SSRFHunter (Server-Side Request Forgery)** | ✅ Complete: non-blind detection + optional OOB support (interactsh) |
| **TemplateForgeHunter (AI-generated custom Nuclei templates)** | ✅ Complete: strong security validation, execution disabled by default |
| **ParamMinerHunter (hidden parameter discovery, arjun-style)** | ✅ Complete: tested over 15 repeated rounds, zero false positives |
| **📚 Hunter training (Knowledge Base)** | ✅ Complete: training notes are injected into planning + a reviewable "suggest template" button |
| DiffScanHunter (differential/incremental scanning) | ✅ Complete: the seventh hunter |
| **Full web-based management dashboard** | ✅ Complete |
| — Start/stop scan + live log | ✅ |
| — Authorized domain (scope) management | ✅ |
| — Hunter management (on/off) | ✅ |
| — Findings + write-up viewer | ✅ |
| — Bounty tracker (submission status + amount) | ✅ |
| — API Keys management (masked) | ✅ |
| — Multi-program (save/load multiple scopes) | ✅ |
| — Run history | ✅ |
| — Settings (rate limit) | ✅ |
| Template Forge (AI-generated custom Nuclei templates) | ✅ Built and tested |

### Security design principles

1. **Fail-closed**: without a valid scope file, the system will not run at all.
2. **Defense in depth**: the output of every stage passes through ScopeGuard again.
3. **Everything is a "candidate" until manually confirmed**: no finding is
   automatically "confirmed", except XSS verified by the headless browser.
4. **Rate limiting is always on**: default is 5 requests per second.
5. **The dashboard listens on 127.0.0.1 only**: never expose this port to the
   internet. It currently has full write access to your system and keys.
6. **No secret is stored in plaintext**: API keys and discovered keys are
   always displayed masked.

> [!WARNING]
> The dashboard has full write access to your system and keys. Never expose its port to the internet.

### Suggested next steps

All previously suggested items have been added (11 complete hunters). For
further expansion:

- Expand the parameter wordlist in ParamMinerHunter (currently 61; full arjun has 25,000+)
- Add a CSRF token validation checker
- Automatic report submission to the HackerOne/Bugcrowd API (currently only creates drafts)

### Regression tests

```bash
python -m pytest -q test_recon_httpx.py test_recon_integration.py
python -m compileall -q .
```

The Recon tests run without network access and verify that the
ProjectDiscovery binary is selected even when `venv/bin/httpx` exists.

### Final release: queue & verification hardening

- Same-run task deduplication with canonical URL targets.
- Old unfinished queue entries are purged when a new scan starts.
- Findings are deduplicated by logical finding signature.
- Param Miner uses multi-sample baselines, differential checks, and repeatability before creating a candidate.
- `candidate` and `verified` remain separate states; hidden-parameter candidates are not auto-verified vulnerabilities.
- Planning retries once on transient LLM errors and rejects unsupported hunter names.

<p align="right"><a href="#bug-bounty-multi-agent-system-overseerhunter">⬆ Back to top</a></p>
