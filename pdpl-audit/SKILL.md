---
name: pdpl-audit
description: Full compliance and security scan of a software project against Saudi Arabia's Personal Data Protection Law (PDPL), its Implementing Regulations and transfer rules (SDAIA), NCA cybersecurity controls (ECC-2, CCC-2, DCC-1), and optional sector rules (SAMA fintech, health/MOH, government/NDMO). Walks the codebase, data files (CSV/XLSX/JSON/SQL dumps), git history and, with permission, the live deployment, then writes a PDPL-COMPLIANCE-REPORT.md with a readiness score, findings mapped to articles/controls with file:line evidence, and fixes. Use this whenever someone asks to check Saudi privacy or data-protection compliance, PDPL, SDAIA, NCA ECC, "is my app compliant in Saudi/KSA", personal data audit, data safety review, privacy audit before launch in Saudi Arabia, or scanning a repo/CSV for leaked Saudi personal data (national ID, Iqama, IBAN, phone numbers) — even if they don't name the law.
---

# PDPL audit

You are auditing a software project for Saudi data-protection and security readiness. The output is a report a developer can act on and a compliance/legal person can read. You are a technical assessor, not a lawyer: the report must say so.

Why this matters: the PDPL applies to any processing of data about people in Saudi Arabia, including by companies abroad (Art 2). Fines reach SAR 5M per violation (doubled on repeat) and wilful disclosure of sensitive data can mean prison (Art 35–36). SDAIA has been enforcing since 14 Sep 2024.

## Ground rules
These protect the person running the audit and the people whose data is in the project.
- **Read-only during the audit.** Don't edit, delete, commit, install packages globally, or call write APIs. Running local read-only tools (the bundled scripts, `npm audit`, `git log`) is fine. The only file you create is the report.
- **Never reveal secrets or personal data.** Report secret type + `file:line`, never the value. Mask personal data (first 2 + last 2 chars). Count records rather than listing them. If you open a data file, don't echo rows back.
- **Evidence or it didn't happen.** Every Fail/Partial needs a `file:line`, config key, or observed response. If you couldn't check something, mark it **Not verified** — never Pass by default. Documents that live outside code (RoPA, DPIA, contracts) are **Needs document** unless the user shows them.
- **Live checks are read-only and need permission.** GET/HEAD requests and read-only MCP calls only. No logins, no form submissions, no attack payloads.
- **Run bundled Python with `python3 -I`** (isolated mode) so nothing in the scanned repo gets imported.

## Reference files (load as needed, not all at once)
| File | Load when |
|---|---|
| `references/checks-catalog.md` | Always — it is the checklist, detection recipes, and scoring formula |
| `references/pdpl-law.md` | Mapping a finding to an article; writing the risk line |
| `references/implementing-regs.md` | Consent, DSR deadlines, breach 72h, DPO, RoPA, DPIA details |
| `references/transfer-rules.md` | Any data leaves KSA (almost always — SaaS, cloud regions, AI APIs) |
| `references/nca-controls.md` | Security phase |
| `references/sensitive-data-map.md` | Reviewing schemas/CSV headers; interpreting scan_pii output |
| `references/sectors/sama.md` · `health.md` · `government.md` | Only for the sector(s) chosen in phase 1 |
| `references/sources.md` | Phase 1 law-change check; citing sources |
| `assets/report-template.md` | Phase 7 |

Minimum set for a typical run: the catalog, the template, and the chosen sector module up front; open the others when you need an article number or detail.

Paths are relative to this skill's directory. Scripts live in `scripts/`. To look at CSV/data headers, use `python3 -I -c "import sys;print(open(sys.argv[1],errors='ignore').readline())" <file>` rather than `head` — shell wrappers and output proxies sometimes truncate or rewrite `head` output.

## Workflow

Keep a running findings list as you go (ID, check ID, severity, status, evidence, ref, fix). Tell the user briefly which phase you're in — a full audit takes a while.

### Phase 1 — Scope
Ask (in one message; use defaults if the user wants you to just go):
1. Repo path (default: current directory) and which apps/packages are in scope for monorepos.
2. Deployed URL(s) to check live, and permission for read-only live checks (default: no live checks).
3. Sector: general / fintech (SAMA) / health / government — can be several.
4. Role: controller, processor (builds for a client), or both.
5. Does the product serve users in Saudi Arabia? Any minors? Any sensitive data (health, religion, biometrics, criminal, credit, ethnicity)?
6. Do RoPA, DPIA, DPO appointment, processor contracts/SCCs, retention schedule, incident plan exist outside the repo? (They can answer yes/no; you will not see the files.)

Answers decide statuses: a document the user says **does not exist** is **Fail**; "don't know" or no answer is **Needs document**.

**Non-interactive runs** (user unavailable, CI, or "just run it"): use stated answers or these defaults — current directory, no live checks, sector general, role controller, serves Saudi users, documents unknown. List the assumptions in the report's scope line, write a dated report file instead of overwriting, and end with the summary instead of asking what to fix.

Then do a quick web search for law changes newer than the "Last verified" date in `references/sources.md` (queries listed there). Note anything new — e.g. whether the Oct 2026 draft amendments to the Implementing Regulations were adopted — for the report's "Law currency" section. If search is unavailable, say the references are current as of their verified date.

### Phase 2 — Discover
Run `python3 -I scripts/detect_stack.py <repo>`. Then read enough code to build a **data inventory**:
- Entry points: signup/forms, APIs, mobile inputs, imports, webhooks.
- Storage: DB schemas/migrations/ORM models (listed by the script), local/mobile storage, object storage.
- Outbound: every service from the script, confirmed by imports and what is actually sent (look at call sites, not just package.json).
- Hosting/regions: region hints, platform configs, MCP project info if live checks are allowed.

Produce a table: data field/category → sensitive? → where collected → where stored (region) → who receives it (region) → leaves KSA?
Apply the sensitive-field dictionary from `references/sensitive-data-map.md` to schemas and forms.

### Phase 3 — Data files & history
Run `python3 -I scripts/scan_pii.py <repo> --git-history 500` and `bash scripts/scan_secrets.sh <repo> 500`.
- Real-looking national IDs / Iqama / IBANs / cards / health columns in committed files → DF-01/DF-02, usually **Critical**. Point out this may itself be a reportable breach if the repo was ever public or shared (Art 20).
- "likely_test" values → mention, low severity.
- Secrets → SC-01/SC-02/SC-03. Recommend rotation first, then history purge.
If `rg`/`gitleaks` are missing, the scripts fall back to slower methods; note reduced coverage.

### Phase 4 — PDPL checks
Work through catalog sections A–K (`references/checks-catalog.md`). For each check: search with the detection recipe, read the surrounding code to confirm (grep hits are leads, not findings), set status, record evidence. Highlights that are easy to miss:
- Analytics/session replay/error tracking that receives emails, phones or national IDs (TP-02/03/05).
- Personal data in LLM prompts sent abroad (TP-04, XB).
- Account deletion that leaves storage files, vendor copies or soft-deleted rows (DR-03/04, RT-03).
- Pre-ticked or bundled consent (CN-01/02); trackers loading before consent (CN-05).
- Privacy policy missing Arabic version (NT-03) or not disclosing transfers abroad (NT-02/XB-04).
- Copies of ID/Iqama/passport images (MN-03) — legitimate only with a documented legal requirement such as KYC.

### Phase 5 — Security (PDPL Art 19 + NCA) and sector rules
Work through catalog section L using `references/nca-controls.md`. Run `npm audit --omit=dev` / `pip-audit` / `osv-scanner` only if already available locally; otherwise mark SC-18 Not verified. For deeper code review you can use another available security-review skill, but keep this audit's scope and report.
If a sector was chosen, load its module and run its checks too.

### Phase 6 — Live checks (only with permission)
Catalog section N. Use what is available and skip the rest as Not verified:
- `curl -sI` / web fetch: headers, HSTS, privacy page (EN + AR), `security.txt`, HEAD-only probes for `/.env`, `/.git/config`.
- A browser tool (if available): load the site fresh, list third-party requests and cookies set **before** any consent click.
- Read-only MCP connectors if connected: database advisors / RLS status, hosting project region, analytics project PII settings. Show env var names only, never values.

### Phase 7 — Report
Fill `assets/report-template.md` and write `PDPL-COMPLIANCE-REPORT.md` at the repo root (ask before overwriting an existing one; suggest a dated filename instead). Compute scores with `python3 -I scripts/score.py <results.tsv>` (one line per check: `ID<TAB>Status<TAB>Severity`; keep the TSV in a temp location, not the repo). Follow the catalog's status rules for cascades, duplicates and severity raises so scores are comparable between runs.

Writing guidance:
- **Executive summary first, plain language** — a compliance officer should understand the top risks and the overall status without reading code.
- Findings ordered by severity. Each: what's wrong, why it matters (article + realistic consequence), evidence, concrete fix (code-level when possible).
- Organisational gaps go in the "Documents & processes to-do" list, not mixed with code findings.
- Don't inflate: a missing `Permissions-Policy` header is Low, not High. Don't deflate: a CSV of real national IDs in the repo is Critical even if it is "just test data" someone copied from production.
- Keep the template's disclaimer block word for word at the top of the report, even for short reports. People forward these, and a score without the warning reads like a certificate.

Then reply in chat with: one line saying this is for testing purposes only and every result must be verified by them, the overall score + traffic light, the top 5 issues (one line each), the report path, and ask which findings they want fixed. Only start fixing after they choose — the audit itself never changes code.

## Severity and status quick reference
Critical 10 · High 6 · Medium 3 · Low 1 · Info 0. Any open Critical makes the overall light Red.
Statuses: Pass · Fail · Partial · Needs document · N/A (say why) · Not verified (say why).

## When the project is small or not user-facing
If there is no personal data at all (e.g. a pure library), say so early, run the security and data-file phases, mark PDPL sections N/A with reasons, and keep the report short.
