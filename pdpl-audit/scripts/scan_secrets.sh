#!/usr/bin/env bash
# Read-only secret scan. Prints file:line:type only — never the secret value.
# Uses gitleaks or trufflehog when installed (redacted output), else a regex fallback.
# Usage: bash scan_secrets.sh <repo_path> [git_commits]   (git_commits default 500)
set -u
REPO="${1:-.}"
COMMITS="${2:-500}"
cd "$REPO" || { echo "cannot enter repo"; exit 1; }

if command -v gitleaks >/dev/null 2>&1; then
  echo "# tool: gitleaks (redacted, last ${COMMITS} commits + working tree)"
  gitleaks detect --no-banner --redact --log-opts="-n ${COMMITS}" --report-format csv --report-path /dev/stdout 2>/dev/null \
    | awk -F, 'NR==1{next}{print $5":"$6":"$1" (commit "$8")"}' | sort -u
  gitleaks detect --no-banner --redact --no-git --report-format csv --report-path /dev/stdout 2>/dev/null \
    | awk -F, 'NR==1{next}{print $5":"$6":"$1" (working tree)"}' | sort -u
  exit 0
fi

if command -v trufflehog >/dev/null 2>&1; then
  echo "# tool: trufflehog (filesystem, values omitted)"
  trufflehog filesystem . --no-update --json 2>/dev/null \
    | python3 -I -c 'import sys,json
for l in sys.stdin:
    try: d=json.loads(l)
    except Exception: continue
    m=d.get("SourceMetadata",{}).get("Data",{}).get("Filesystem",{})
    print(f"{m.get(\"file\")}:{m.get(\"line\")}:{d.get(\"DetectorName\")} verified={d.get(\"Verified\")}")' | sort -u
  exit 0
fi

echo "# tool: regex fallback (install gitleaks for better coverage)"
EXCL='--exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist --exclude-dir=build --exclude-dir=.next --exclude-dir=Pods --exclude-dir=vendor --exclude-dir=DerivedData --exclude=*.lock --exclude=package-lock.json'
check() { # $1 = type, $2 = regex
  # shellcheck disable=SC2086
  grep -rInE $EXCL "$2" . 2>/dev/null | cut -d: -f1,2 | while read -r loc; do echo "${loc}:$1"; done
}
check "private_key"          '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----'
check "aws_access_key"       'AKIA[0-9A-Z]{16}'
check "stripe_live_secret"   'sk_live_[0-9a-zA-Z]{20,}'
check "openai_key"           'sk-(proj-)?[A-Za-z0-9_-]{32,}'
check "anthropic_key"        'sk-ant-[A-Za-z0-9_-]{20,}'
check "google_api_key"       'AIza[0-9A-Za-z_-]{35}'
check "github_token"         'gh[pousr]_[A-Za-z0-9]{36,}'
check "slack_token"          'xox[baprs]-[A-Za-z0-9-]{10,}'
check "jwt_like"             'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
check "supabase_service_role_env" 'SUPABASE_SERVICE_ROLE(_KEY)?[[:space:]]*[=:][[:space:]]*["'"'"']?eyJ'
check "public_env_secret"    '(NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP)_[A-Z_]*(SECRET|SERVICE_ROLE|PRIVATE)[A-Z_]*[[:space:]]*='
check "generic_secret_assignment" '(password|passwd|secret|api_key|apikey|access_token)[[:space:]]*[=:][[:space:]]*["'"'"'][^"'"'"'$\{]{8,}["'"'"']'

echo "# tracked env files:"
git ls-files 2>/dev/null | grep -E '(^|/)\.env($|\.)' | grep -vE '\.example$|\.sample$|\.template$' || echo "(none)"

echo "# secrets in last ${COMMITS} commits (regex, paths only):"
git log -p -n "$COMMITS" --no-color 2>/dev/null \
  | grep -E '^\+\+\+ b/|^\+.*(-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|sk_live_|sk-ant-|sk-proj-|gh[pousr]_[A-Za-z0-9]{36}|SERVICE_ROLE[A-Z_]*=.?eyJ)' \
  | awk '/^\+\+\+ b\//{f=substr($0,7);next}{print f": secret-like line added in history"}' | sort -u
