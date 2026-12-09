# AgentReview

A **multi-agent code review system**. Paste Python or JavaScript and a team of cooperating agents reviews it, then shows its verdict, ranked findings with CWE references and fixes, and the full agent-to-agent conversation.

```
              ┌────────────┐
  code ─────► │  Planner   │  decides which specialists are worth running
              └─────┬──────┘
        ┌───────────┼───────────┐        run in parallel (thread pool)
   ┌────▼────┐ ┌────▼───┐ ┌─────▼────┐
   │Security │ │  Bug   │ │  Style   │   each inspects the same parsed AST
   └────┬────┘ └────┬───┘ └─────┬────┘
        └───────────┼───────────┘
              ┌─────▼──────┐
              │   Judge    │  dedupes, cross-checks agents, filters low confidence, ranks, gives a verdict
              └─────┬──────┘
              ┌─────▼──────┐
              │ Explainer  │  adds CWE + rationale + fix; optional LLM-written fixes
              └────────────┘
```

## Run it

**Zero install (Python 3.9+):**
```bash
python3 devserver.py            # http://127.0.0.1:8000
python3 -m agentreview some_file.py          # CLI; exit code 1 when verdict is "block"
```

**FastAPI + Docker (deployment):**
```bash
docker build -t agentreview .
docker run -p 8000:8000 agentreview          # http://localhost:8000  (docs at /docs)
# or without Docker:  pip install -r requirements.txt && uvicorn api:app --port 8000
```

**Optional LLM-written fixes** (any OpenAI-compatible API: OpenAI, Mistral, Groq, local Ollama):
```bash
export LLM_API_KEY=...  LLM_BASE_URL=https://api.mistral.ai/v1  LLM_MODEL=mistral-small-latest
```
Without a key everything still works offline using the built-in CWE knowledge base.

## What it detects

| Agent | Rules |
|-------|-------|
| Security | hardcoded secrets/tokens (CWE-798), `eval`/`exec` (CWE-95), shell injection (CWE-78), SQL injection (CWE-89), unsafe pickle/yaml (CWE-502), weak hashes (CWE-327), disabled TLS verification (CWE-295), debug mode (CWE-489), XSS sinks in JS (CWE-79) |
| Bug | mutable defaults, bare/swallowed `except`, `is` with literals, `== None`, unclosed files, unreachable code, division by zero, syntax errors |
| Style | long functions, many parameters, deep nesting, cyclomatic complexity, missing docstrings, star imports |

## API

`POST /api/review` with `{"code": "...", "filename": "app.py"}` returns the verdict, risk score (0-100), plan, per-agent timings, findings and the agent message trace. `GET /api/health` reports the active LLM provider and agents.

## Tests and evaluation

```bash
python3 -m unittest discover -s tests -v     # 18 tests: rules, orchestration, judge, LLM fallback, HTTP API
python3 -m eval.run_eval                     # per-rule precision / recall on labelled cases
```

> **Be honest about the eval.** The 38 labelled cases were written together with the rules, so a 1.00 score is a regression check, not evidence of accuracy. To get a number you can defend in an interview, add 30+ snippets from real or intentionally vulnerable Python projects that you did not write the rules against, and report the precision and recall you actually measure.

## Design decisions

- **Real multi-agent coordination**: specialists run concurrently, and one failing agent is isolated (the review still completes and the error is shown in the trace).
- **The Judge is a distinct agent**: it merges duplicates, raises confidence when two agents flag the same line and drops low-confidence noise.
- **Deterministic first, LLM second**: findings come from AST analysis, so results are reproducible and testable; the LLM only writes explanations. Its failure falls back to the knowledge base.
- **Prompt-injection aware**: reviewed code is untrusted, so the system prompt marks it as data, the snippet is wrapped in tags, LLM calls are capped at 5 per review, and the UI renders output with `textContent` only.
- **Input limits**: 200,000-character cap, JSON body validation, https-only LLM endpoint (or localhost).
- **Container hygiene**: slim image, non-root user, health check.

## Layout

```
agentreview/    models, agents, orchestrator (planner/judge/explainer), llm, knowledge base, CLI
api.py          FastAPI service           devserver.py   zero-dependency server, same API
static/         single-page UI            eval/          labelled cases + scorer
tests/          unit + API tests          Dockerfile
```

## Ideas to extend

Add a JavaScript AST agent, a dependency-vulnerability agent, GitHub PR integration (review on pull request via webhook), or a RAG agent that retrieves from the OWASP cheat sheets.

## Semgrep (optional, off by default)

Install Semgrep (`pip install semgrep`) and enable it with `--semgrep` on the CLI or
`SEMGREP_ENABLED=1` for the server. Rules come from `SEMGREP_CONFIG` if set, otherwise the registry packs `p/python` / `p/javascript`
(these download rules, so they need internet; point `SEMGREP_CONFIG` at a local rules folder to run
offline). `auto` is not used: Semgrep rejects it together with `--metrics=off`.
Semgrep only scans git-tracked files when you run it by hand inside a repo, so `git add` a new test file
first; AgentReview itself scans from a temp folder and is not affected.

Tests use a hand-written fixture in Semgrep's documented JSON format and a stub binary, not the
real tool. Confirm on a real install before relying on it.
Known gap: the same bug reported by both a built-in rule and Semgrep is counted twice in the risk
score (cross-tool de-duplication by line + CWE is the next planned change).

## Quality agent: concise rewrites and library suggestions

Spots verbose, hand-rolled code (typical of AI-generated output) and shows a shorter rewrite next to the
original block, plus the library that does the job. Python only, on by default, off with
`QUALITY_ENABLED=0` or `Orchestrator(quality=False)`.

| Rule | Spots | Suggests | Library |
|---|---|---|---|
| QUAL001 | `out = []` + loop + `append` | list comprehension | built-in |
| QUAL002 | `if k in d: d[k] += 1 else: d[k] = 1` | `defaultdict(int)` / `Counter` | collections (stdlib) |
| QUAL003 | `for i in range(len(x))` | iterate directly / `enumerate` | built-in |
| QUAL004 | `total = 0` + loop + `+=` (or `""` + `+=`) | `sum()` / `"".join()` | built-in |
| QUAL005 | `found = False` + loop + `break` | `any()` | built-in |
| QUAL006 | loop + `try/except` + `time.sleep` | `@retry` decorator | tenacity (`pip install tenacity`) |
| QUAL007 | `__init__` that only copies arguments | `@dataclass` | dataclasses (stdlib) |
| QUAL008 | `urllib.request.urlopen` | `requests.get(..., timeout=10)` | requests (`pip install requests`) |
| QUAL009 | several `sys.argv[n]` reads | `argparse` | argparse (stdlib) |

Design rules:
- Findings are severity `info`: they add 0 to the risk score and cannot change a block / approve verdict.
- Rules are strict on purpose. A loop is rewritten only when the behaviour is provably the same (list set up
  on the line right before the loop and not read inside it; `any()` only when the loop has a `break`; no
  rewrite if the loop variable is used after the loop). Tests run the old and new code and compare results.
- Limits: the init line must be directly before the loop; comments inside a rewritten block are not carried
  into the suggestion (the original block is shown beside it); QUAL008/QUAL006 are judgement calls, so they
  carry lower confidence. Review a suggestion before applying it.

## Automatic fixes (review, then apply)

```powershell
python -m agentreview app.py --fix                  # show a diff, write nothing
python -m agentreview app.py --fix --include-unsafe # also include fixes that change behaviour
python -m agentreview app.py --apply                # write the fixes; saves app.py.bak first
```

The web UI has a **Suggest fixes** button that shows the same diff, with **Apply to editor** and **Copy patched code**. The API is `POST /api/fix` with `{"code", "filename", "include_unsafe"}`; it returns `changed`, `diff`, `patched`, `applied`, `held_back`, `before` and `after`.

**Fixable rules:** BUG001 (mutable default), BUG002 (bare except), BUG004 (`is` with a literal), BUG005 (`== None`), SEC001 (hardcoded secret to env var), SEC005 (`yaml.load` to `safe_load`), SEC006 (weak hash), SEC007 (TLS verify), SEC008 (debug mode), and the drop-in quality rewrites QUAL001, QUAL003, QUAL004, QUAL005. Rules that need judgement (SQL/shell injection, eval, pickle, QUAL002/006/007/008/009) are never auto-fixed.

**The safety gate.** A fix is offered only if, after applying it, the real reviewer re-run on the patched code shows that
1. the file still parses,
2. the targeted finding is gone,
3. no new non-info finding appeared, and
4. the risk score did not go up.

Fixes run in rounds (review, fix, review) until nothing more applies, and each round is gated again. Fixes marked *changes behaviour* (hash algorithm, TLS verification, secrets moved to environment variables, bare `except`, or a rewrite that deletes comments) are held back unless you pass `--include-unsafe`.

**Writing to disk.** `--apply` makes a backup first (`.bak`, then `.bak2`, ... so one is never overwritten), refuses if the file changed since it was reviewed, and keeps Windows line endings.

**Tests.** The quality rewrites are checked by running the old and new code on the same inputs; the gate itself is checked by deliberately feeding it broken fixers.
