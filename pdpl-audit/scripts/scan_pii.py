#!/usr/bin/env python3
"""Scan a repository for Saudi personal data in data files (CSV, XLSX, JSON, SQL, logs...)
and optionally in recent git history.

Read-only. Standard library only. Prints JSON to stdout. Never prints full values:
samples are masked (first 2 + last 2 characters).

Usage:
  python3 -I scan_pii.py <repo_path> [--git-history N] [--all-text] [--max-mb 25]

  --git-history N  also scan lines added in the last N commits (default 0 = off)
  --all-text       scan every text file, not only data-like files (slower, noisier)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import zipfile
from xml.etree import ElementTree

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".nuxt", ".svelte-kit",
    "Pods", "DerivedData", ".gradle", ".venv", "venv", "__pycache__", ".turbo", ".cache",
    "coverage", ".expo", "target", ".idea", ".vscode",
}
DATA_EXT = {
    ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".sql", ".log", ".txt", ".xlsx",
    ".xml", ".yaml", ".yml", ".dump", ".bak", ".psv", ".dat",
}
TEXT_EXT_EXTRA = {
    ".js", ".ts", ".tsx", ".jsx", ".py", ".rb", ".go", ".swift", ".kt", ".java",
    ".dart", ".php", ".md", ".html", ".env", ".ini", ".toml", ".cfg",
}
DATA_DIR_HINTS = ("seed", "fixture", "mock", "sample", "dump", "export", "backup", "data", "public", "static", "logs")

RE = {
    "saudi_national_id": re.compile(r"(?<![\d])1\d{9}(?![\d])"),
    "saudi_iqama": re.compile(r"(?<![\d])2\d{9}(?![\d])"),
    "saudi_mobile": re.compile(r"(?<![\d+])(?:\+?966|00966)5[0-9]\d{7}(?![\d])|(?<![\d])05[0-9]\d{7}(?![\d])"),
    "saudi_iban": re.compile(r"\bSA\d{2}[0-9A-Z]{20}\b", re.IGNORECASE),
    "payment_card": re.compile(r"(?<![\d])(?:\d[ -]?){13,19}(?![\d])"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
}
EMAIL_IGNORE = re.compile(r"@(example\.(com|org|net)|test\.|localhost|users\.noreply\.github\.com|sentry\.io|.*\.(png|jpg|svg|gif|webp))", re.I)
IP_IGNORE = re.compile(r"^(0\.|127\.|10\.|192\.168\.|255\.|172\.(1[6-9]|2\d|3[01])\.|1\.2\.3\.4$|8\.8\.)")

SENSITIVE_KEYWORDS = {
    "health": ["health", "medical", "diagnos", "disease", "allerg", "medication", "prescription", "blood_type",
               "bloodtype", "pregnan", "disabilit", "mental", "symptom", "lab_result", "icd10",
               "صحة", "تشخيص", "مرض", "دواء", "حساسية", "فصيلة", "حمل", "إعاقة"],
    "religion_belief_politics": ["religion", "sect", "madhhab", "belief", "political", "دين", "مذهب", "طائفة"],
    "ethnicity_origin": ["race", "ethnic", "tribe", "qabila", "عرق", "قبيلة"],
    "biometric_genetic": ["fingerprint", "faceprint", "face_embedding", "iris", "voiceprint", "biometric", "dna",
                          "genom", "genetic", "بصمة", "جيني"],
    "criminal": ["criminal", "conviction", "offense", "offence", "arrest", "سوابق", "جنائي"],
    "parentage_unknown": ["unknown_parent", "foundling", "مجهول"],
    "credit": ["credit_score", "simah", "loan", "debt", "installment", "قرض", "مديونية", "سمة"],
    "identity_document": ["national_id", "nationalid", "iqama", "id_number", "hawiya", "passport", "هوية",
                          "إقامة", "جواز", "سجل_مدني"],
    "children": ["minor", "guardian", "parent_consent", "طفل", "قاصر", "ولي_الأمر"],
}


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban):
    s = iban.upper()
    if len(s) != 24:
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return int(num) % 97 == 1


def looks_test(value):
    digits = re.sub(r"\D", "", value)
    if not digits:
        return False
    if len(set(digits)) <= 2:
        return True
    if digits in "01234567890123456789" or digits[1:] in "1234567890123456789":
        return True
    return False


def mask(value):
    v = value.strip()
    if len(v) <= 4:
        return "•" * len(v)
    return v[:2] + "•" * (len(v) - 4) + v[-2:]


def classify(text):
    """Yield (type, value, likely_test) for every validated match in text."""
    for typ, rx in RE.items():
        for m in rx.finditer(text):
            val = m.group(0)
            if typ in ("saudi_national_id", "saudi_iqama"):
                if not luhn_ok(val):
                    continue
            elif typ == "payment_card":
                digits = re.sub(r"\D", "", val)
                if not (13 <= len(digits) <= 19) or not luhn_ok(digits):
                    continue
                if len(digits) == 10:
                    continue
            elif typ == "saudi_iban":
                if not iban_ok(val):
                    continue
            elif typ == "email":
                if EMAIL_IGNORE.search(val):
                    continue
            elif typ == "ipv4":
                if IP_IGNORE.match(val):
                    continue
            numeric = typ not in ("email", "ipv4")
            yield typ, val, (looks_test(val) if numeric else False)


def header_hits(header_line):
    hits = {}
    low = header_line.lower()
    for cat, words in SENSITIVE_KEYWORDS.items():
        found = [w for w in words if w in low]
        if found:
            hits[cat] = sorted(set(found))
    return hits


def read_xlsx_text(path):
    out = []
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.namelist() if n.startswith("xl/sharedStrings") or n.startswith("xl/worksheets/sheet")]
        for n in names:
            try:
                root = ElementTree.fromstring(z.read(n))
            except ElementTree.ParseError:
                continue
            for el in root.iter():
                if el.text and el.tag.endswith(("}t", "}v")):
                    out.append(el.text)
    return "\n".join(out)


class Result:
    def __init__(self):
        self.files = {}

    def add(self, location, typ, val, test):
        f = self.files.setdefault(location, {"counts": {}, "likely_test_counts": {}, "samples": {}, "sensitive_headers": {}})
        key = "likely_test_counts" if test else "counts"
        f[key][typ] = f[key].get(typ, 0) + 1
        s = f["samples"].setdefault(typ, [])
        if len(s) < 3 and not test:
            m = mask(val)
            if m not in s:
                s.append(m)

    def headers(self, location, hits):
        if hits:
            f = self.files.setdefault(location, {"counts": {}, "likely_test_counts": {}, "samples": {}, "sensitive_headers": {}})
            for k, v in hits.items():
                f["sensitive_headers"].setdefault(k, [])
                f["sensitive_headers"][k] = sorted(set(f["sensitive_headers"][k]) | set(v))


def wanted(path, all_text):
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path).lower()
    if base.endswith(".lock") or base in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "composer.lock"):
        return False
    if ext in DATA_EXT:
        return True
    if all_text and (ext in TEXT_EXT_EXTRA or base.startswith(".env")):
        return True
    if base.startswith(".env") or ext == "":
        return any(h in path.lower() for h in DATA_DIR_HINTS) or base.startswith(".env")
    return False


def scan_tree(root, res, all_text, max_bytes):
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            if not wanted(rel, all_text):
                continue
            try:
                if os.path.getsize(p) > max_bytes or os.path.islink(p):
                    continue
                if p.lower().endswith(".xlsx"):
                    text = read_xlsx_text(p)
                    first = text.split("\n", 1)[0]
                else:
                    with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                    first = text.split("\n", 1)[0]
            except (OSError, zipfile.BadZipFile):
                continue
            scanned += 1
            if rel.lower().endswith((".csv", ".tsv", ".psv", ".xlsx")):
                res.headers(rel, header_hits(first))
            for lineno, line in enumerate(text.splitlines(), 1):
                for typ, val, test in classify(line):
                    res.add(rel, typ, val, test)
    return scanned


def scan_git(root, res, n):
    try:
        out = subprocess.run(
            ["git", "-C", root, "log", "-p", "-n", str(n), "--no-color", "--format=commit %h", "--diff-filter=AM"],
            capture_output=True, text=True, errors="ignore", timeout=300,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return 0
    commit, path, commits, new_file, first_added = None, None, set(), False, False
    for line in out.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1]
            commits.add(commit)
        elif line.startswith("+++ b/"):
            path = line[6:]
            first_added = True
        elif line.startswith("new file mode"):
            new_file = True
        elif line.startswith("diff --git"):
            new_file = False
        elif line.startswith("+") and not line.startswith("+++") and path:
            if first_added and new_file and path.lower().endswith((".csv", ".tsv", ".psv")):
                res.headers(f"git:{commit}:{path}", header_hits(line[1:]))
            first_added = False
            if any(seg in SKIP_DIRS for seg in path.split("/")) or path.endswith((".lock", "package-lock.json")):
                continue
            for typ, val, test in classify(line[1:]):
                res.add(f"git:{commit}:{path}", typ, val, test)
    return len(commits)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--git-history", type=int, default=0)
    ap.add_argument("--all-text", action="store_true")
    ap.add_argument("--max-mb", type=float, default=25)
    a = ap.parse_args()
    root = os.path.abspath(a.repo)
    if not os.path.isdir(root):
        print(json.dumps({"error": "not a directory"}))
        sys.exit(1)
    res = Result()
    scanned = scan_tree(root, res, a.all_text, int(a.max_mb * 1024 * 1024))
    commits = scan_git(root, res, a.git_history) if a.git_history > 0 else 0
    files = {k: v for k, v in res.files.items() if v["counts"] or v["sensitive_headers"] or v["likely_test_counts"]}
    totals = {"working_tree": {}, "git_history": {}}
    for loc, v in files.items():
        bucket = totals["git_history" if loc.startswith("git:") else "working_tree"]
        for t, c in v["counts"].items():
            bucket[t] = bucket.get(t, 0) + c
    print(json.dumps({
        "files_scanned": scanned,
        "git_commits_scanned": commits,
        "totals_real_looking": totals,
        "findings": files,
        "validation": "national IDs/Iqama and cards pass Luhn; IBANs pass ISO 13616 mod-97; phones match Saudi mobile formats; emails/IPs are pattern-only",
        "note": "Samples are masked. 'likely_test_counts' = values that look synthetic (repeated/sequential digits). Validate before concluding real personal data is present.",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
