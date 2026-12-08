<p align="center">
  <img src="assets/banner.png" alt="تأكَّد من الخصوصية والأمان قبل ما تنشر مشروعك" width="100%">
</p>

# pdpl-audit — Saudi PDPL & security compliance scanner 

[![skills.sh](https://skills.sh/b/AliCreating/PDPL)](https://skills.sh/AliCreating/PDPL)

An agent skill that audits a software project for readiness under Saudi Arabia's **Personal Data Protection Law (PDPL)** and related rules, then writes a report with a score, findings mapped to articles and controls, `file:line` evidence, and fixes.

> [!WARNING]
> **For testing purposes only. Verify everything yourself.**
> This is an experimental tool, not legal advice, not a security audit and not proof of compliance. It can miss real violations, report false ones, and rely on outdated or wrong legal summaries. Do not make legal, business or release decisions based on its output. See the [full disclaimer](#disclaimer).

**Covers**
- PDPL (43 articles), Implementing Regulations, Transfer Regulations, SCCs and transfer risk assessment (SDAIA)
- NCA cybersecurity controls: ECC-2:2024, CCC-2:2024, DCC-1:2022 (software-relevant subset)
- Optional sector modules: SAMA (fintech/banking), health (MOH/SHIE), government (NDMO/DGA)
- Data files: CSV/XLSX/JSON/SQL dumps, seeds, logs and the last 500 commits, scanned for Saudi national IDs, Iqama numbers, IBANs, mobile numbers, cards, emails, and sensitive column names (English + Arabic)
- Live read-only checks of the deployed site (headers, privacy page, trackers before consent) when you allow it

**Does not:** change your code during the audit, print secrets or personal data, or give legal advice.

## Install

With the [skills CLI](https://github.com/vercel-labs/skills) (works with Claude Code and other agents):
```bash
npx skills add AliCreating/PDPL
```

Or with the bundled installer (Claude Code):
```bash
npx github:AliCreating/PDPL
```
Add `--project` to install into the current project's `.claude/skills/` instead of your home folder, or `--force` to update an existing install.

Manual: copy `pdpl-audit/` into `~/.claude/skills/`.

Requirements: Python 3.8+ (standard library only), git, bash. Optional for better coverage: `ripgrep`, `gitleaks` or `trufflehog`, `npm audit` / `pip-audit` / `osv-scanner`.

## Use
In Claude Code, inside the project you want to check:
```
/pdpl-audit
```
or just ask: "check if this app is PDPL compliant", "audit this repo for Saudi data protection", "scan our CSV exports for leaked national IDs".

The agent asks a few scoping questions (live URL, sector, documents you already have), runs the scan in 7 phases, writes `PDPL-COMPLIANCE-REPORT.md` at the repo root, and offers to fix the findings you pick.

## Scripts (usable on their own)
```bash
python3 -I pdpl-audit/scripts/detect_stack.py <repo>                     # stack, services, regions, permissions
python3 -I pdpl-audit/scripts/scan_pii.py <repo> --git-history 500       # Saudi personal data in files + history (masked output)
bash pdpl-audit/scripts/scan_secrets.sh <repo> 500                       # secrets (file:line:type only)
python3 -I pdpl-audit/scripts/score.py <results.tsv>                     # readiness score from check results
```

## What is verified
The PDPL law text and NCA ECC-2:2024 were checked against the official documents. The Implementing Regulations, transfer rules, CCC, DCC and sector modules were built from secondary summaries; see `pdpl-audit/references/sources.md`.

## Keeping it current
Law references carry a "Last verified" date (`pdpl-audit/references/sources.md`). Each run the agent web-searches for newer SDAIA / NCA / SAMA / NDMO changes and notes them in the report. Pull requests updating the references are welcome — please cite the official source.

## Disclaimer
**This project is provided for testing and educational purposes only. You are responsible for checking everything yourself.**

- **Not legal advice.** Using it creates no advisory or professional relationship. Consult a qualified Saudi data-protection lawyer.
- **Not an audit or certification.** A high score or a "Green" result does not mean you comply with any law, or that your system is secure.
- **It can be wrong.** An AI agent does the review and the scripts use pattern matching. Expect missed issues, false positives and mistakes in article or control references.
- **The legal content may be incomplete, wrong or out of date.** Much of it comes from secondary summaries, not official texts (see "What is verified"). The Arabic texts published by SDAIA, NCA, SAMA and other authorities are the binding versions.
- **Verify every finding, and everything not found,** against the official sources before acting.
- **Protect your data.** The agent reads your code and data files, and what it reads is processed by your AI provider. Run it only where you are allowed to, preferably without real personal data. Output masking is a safeguard, not a guarantee, so review the report before sharing it.
- **No warranty, no liability.** Use it at your own risk. The authors and contributors accept no responsibility for fines, losses, breaches or any other damage arising from its use.
- **No affiliation.** This project is not affiliated with or endorsed by SDAIA, NCA, SAMA or any government body.

## License
MIT — see [LICENSE](LICENSE).
