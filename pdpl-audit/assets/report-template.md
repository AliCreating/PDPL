# PDPL & Security Compliance Report

**Project:** {{project name / repo}}  
**Date:** {{YYYY-MM-DD}}  
**Scope:** {{paths, apps, deployed URLs checked}} · **Sector modules:** {{general / SAMA / health / government}} · **Role:** {{controller / processor}}  
**Frameworks:** Saudi PDPL + Implementing Regulations + Transfer Regulations (SDAIA) · NCA ECC-2:2024 / CCC-2:2024 / DCC-1:2022 {{+ sector}}  
**Assessment type:** automated-assisted technical review (code, data files, last {{N}} commits{{, live read-only checks}})

> **FOR TESTING PURPOSES ONLY. VERIFY EVERYTHING YOURSELF.**
> This report was produced by an AI agent using pattern matching and legal summaries that may be incomplete, wrong or out of date. It is not legal advice, not a security audit and not proof of compliance. It may miss real violations and may report false ones. A high score does not mean you comply. Check every finding, and everything not found, against the official texts and with a qualified Saudi data-protection lawyer before acting. No warranty; use at your own risk.

---

## 1. Executive summary

**Overall readiness: {{score}}/100 — {{Red / Amber / Green}}**

| Area | Score | Status | Open Critical | Open High |
|---|---|---|---|---|
| PDPL (privacy obligations) | {{}} | {{}} | {{}} | {{}} |
| Security (PDPL Art 19 + NCA) | {{}} | {{}} | {{}} | {{}} |
| Data files & repo hygiene | {{}} | {{}} | {{}} | {{}} |
| Sector rules ({{sector}}) | {{}} | {{}} | {{}} | {{}} |

**Top risks (plain language):**
1. {{one sentence a non-engineer understands + article}}
2. …
3. …

**What was not checked:** {{e.g. live site, organisational documents, cloud console settings}}

**Law currency:** References verified as of {{date}}. {{Changes found in this run's web check, e.g. status of Oct 2026 draft amendments, new SDAIA adequacy list}}.

---

## 2. Personal data inventory

| Data / category | Sensitive? | Collected at | Stored in (region) | Shared with (region) | Leaves KSA? |
|---|---|---|---|---|---|
| {{e.g. national ID}} | {{No — high-risk identifier}} | {{signup form `app/signup/page.tsx`}} | {{Supabase (eu-central-1)}} | {{—}} | {{Yes}} |

### Cross-border transfers
| Destination service | Data sent | Location | Safeguard documented (SCCs/BCRs/cert)? | Risk assessment? |
|---|---|---|---|---|

---

## 3. Findings

Ordered by severity. Evidence paths are relative to the repo root. Personal data and secrets are masked.

### {{F-01}} · {{Title}} — **{{Critical}}**
- **Check:** {{DF-01}} · **Rule:** {{PDPL Art 19; NCA ECC 2-7}}
- **Evidence:** `{{path:line}}` — {{what was observed, masked}}
- **Why it matters:** {{consequence; penalty exposure e.g. Art 36 up to SAR 5M}}
- **Fix:** {{concrete steps / code change}}
- **Effort:** {{S / M / L}}

{{repeat}}

---

## 4. Compliance matrix

| Check | Requirement | Ref | Status | Finding |
|---|---|---|---|---|
| NT-01 | Privacy policy available before collection | PDPL Art 12 | {{Pass/Fail/Partial/Needs document/N/A/Not verified}} | {{F-xx}} |

---

## 5. Documents & processes to-do (organisational)

| Item | Ref | Status | Next step |
|---|---|---|---|
| Records of processing activities (RoPA) | Art 31 | {{}} | Use SDAIA template; keep 5 yrs after processing ends |
| Data Protection Impact Assessment | Art 22 | {{}} | Required because: {{triggers found}} |
| DPO appointment & publication | Art 30, Regs | {{}} | {{}} |
| SDAIA National Register registration | Regs | {{}} | {{}} |
| Processor contracts / DPAs | Art 8 | {{}} | {{}} |
| SDAIA SCCs + transfer risk assessment | Art 29 | {{}} | One per non-KSA destination in §2 |
| Retention schedule | Art 18 | {{}} | {{}} |
| Breach response plan (SDAIA within 72h via National Data Governance Platform) | Art 20 | {{}} | {{}} |

---

## 6. Recommended remediation order
1. **Now (Critical):** {{…}}
2. **Next 30 days (High):** {{…}}
3. **Next quarter (Medium/Low + documents):** {{…}}

---

## 7. Watch list — pending regulatory changes
- {{e.g. SDAIA draft amendments to Implementing Regulations (consultation closed 5 Nov 2026): breach notification without harm threshold, stricter DPO registration, wider DPIA duty. Status as of this run: …}}

---

## Appendix A — Method
- Tools run: {{detect_stack.py, scan_pii.py (N files, M commits), scan_secrets.sh (tool used), dependency audit, live checks}}
- Limitations: {{heuristic pattern matching, no runtime testing, no access to cloud consoles, etc.}}

## Appendix B — Scoring
Weights Critical 10 / High 6 / Medium 3 / Low 1. Score = 100 × (1 − lost / max) per area, where Fail counts full weight and Partial or Needs-document count half. Any open Critical sets the light to Red.

## Appendix C — Sources
{{list official and secondary sources used, with links}}
