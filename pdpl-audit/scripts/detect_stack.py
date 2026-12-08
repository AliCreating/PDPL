#!/usr/bin/env python3
"""Fingerprint a repository: languages, frameworks, data stores, third-party services that may
receive personal data, hosting/region hints, mobile permissions, and governance docs.

Read-only. Standard library only. Prints JSON. Never prints secret values (env var NAMES only).
Usage: python3 -I detect_stack.py <repo_path>
"""
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", "Pods", "DerivedData",
             ".venv", "venv", "__pycache__", ".gradle", "target", ".turbo", ".expo", "coverage"}

# substring in dependency name / import -> (service, category, default data location note)
SERVICES = {
    "posthog": ("PostHog", "analytics", "US or EU cloud unless self-hosted"),
    "mixpanel": ("Mixpanel", "analytics", "US/EU"),
    "amplitude": ("Amplitude", "analytics", "US/EU"),
    "@segment": ("Segment", "analytics/CDP", "US/EU"),
    "google-analytics": ("Google Analytics", "analytics", "US/global"),
    "gtag": ("Google Analytics", "analytics", "US/global"),
    "firebase": ("Firebase/Google", "backend/analytics/push", "multi-region, often US"),
    "@sentry": ("Sentry", "error tracking", "US/EU"),
    "sentry-sdk": ("Sentry", "error tracking", "US/EU"),
    "bugsnag": ("Bugsnag", "error tracking", "US/EU"),
    "datadog": ("Datadog", "logging/APM", "US/EU"),
    "logrocket": ("LogRocket", "session replay", "US"),
    "hotjar": ("Hotjar", "session replay", "EU"),
    "clarity": ("Microsoft Clarity", "session replay", "US"),
    "fullstory": ("FullStory", "session replay", "US/EU"),
    "openai": ("OpenAI", "AI/LLM", "US"),
    "@anthropic-ai": ("Anthropic", "AI/LLM", "US"),
    "anthropic": ("Anthropic", "AI/LLM", "US"),
    "@ai-sdk": ("Vercel AI SDK (provider varies)", "AI/LLM", "provider dependent"),
    "google-generativeai": ("Google Gemini", "AI/LLM", "US/global"),
    "@google/genai": ("Google Gemini", "AI/LLM", "US/global"),
    "cohere": ("Cohere", "AI/LLM", "US/CA"),
    "@supabase": ("Supabase", "database/auth/storage", "project region (check)"),
    "supabase": ("Supabase", "database/auth/storage", "project region (check)"),
    "@prisma": ("Prisma (DB via DATABASE_URL)", "database ORM", "DB host region (check)"),
    "mongoose": ("MongoDB", "database", "cluster region (check)"),
    "mongodb": ("MongoDB", "database", "cluster region (check)"),
    "@planetscale": ("PlanetScale", "database", "region (check)"),
    "@neondatabase": ("Neon", "database", "region (check)"),
    "@upstash": ("Upstash", "database/cache", "region (check)"),
    "aws-sdk": ("AWS", "cloud", "region (check)"),
    "@aws-sdk": ("AWS", "cloud", "region (check)"),
    "boto3": ("AWS", "cloud", "region (check)"),
    "@google-cloud": ("Google Cloud", "cloud", "region (check)"),
    "@azure": ("Azure", "cloud", "region (check)"),
    "stripe": ("Stripe", "payments", "US/IE"),
    "moyasar": ("Moyasar", "payments", "KSA"),
    "tap-payments": ("Tap Payments", "payments", "GCC"),
    "hyperpay": ("HyperPay", "payments", "KSA/GCC"),
    "checkout-sdk": ("Checkout.com", "payments", "UK/global"),
    "tabby": ("Tabby", "BNPL", "UAE/KSA"),
    "tamara": ("Tamara", "BNPL", "KSA"),
    "twilio": ("Twilio", "SMS/voice", "US"),
    "unifonic": ("Unifonic", "SMS", "KSA"),
    "msegat": ("Msegat", "SMS", "KSA"),
    "@sendgrid": ("SendGrid", "email", "US"),
    "resend": ("Resend", "email", "US"),
    "mailgun": ("Mailgun", "email", "US/EU"),
    "postmark": ("Postmark", "email", "US"),
    "nodemailer": ("SMTP (provider varies)", "email", "provider dependent"),
    "@aws-sdk/client-ses": ("AWS SES", "email", "region (check)"),
    "intercom": ("Intercom", "support/CRM", "US/EU/AU"),
    "zendesk": ("Zendesk", "support", "US/EU"),
    "hubspot": ("HubSpot", "CRM", "US/EU"),
    "@clerk": ("Clerk", "auth", "US"),
    "auth0": ("Auth0", "auth", "tenant region (check)"),
    "next-auth": ("NextAuth/Auth.js", "auth", "self (DB region)"),
    "onesignal": ("OneSignal", "push", "US"),
    "expo-notifications": ("Expo Push", "push", "US"),
    "@react-native-firebase": ("Firebase (RN)", "backend/analytics/push", "often US"),
    "revenuecat": ("RevenueCat", "subscriptions", "US"),
    "react-native-purchases": ("RevenueCat", "subscriptions", "US"),
    "algolia": ("Algolia", "search", "region (check)"),
    "cloudinary": ("Cloudinary", "media", "US/EU"),
    "uploadthing": ("UploadThing", "file storage", "US"),
    "@vercel/blob": ("Vercel Blob", "file storage", "region (check)"),
    "@vercel/analytics": ("Vercel Analytics", "analytics", "US/global"),
    "facebook": ("Meta SDK/Pixel", "ads/analytics", "US"),
    "fbsdk": ("Meta SDK", "ads/analytics", "US"),
    "appsflyer": ("AppsFlyer", "attribution", "US/EU"),
    "react-native-adjust": ("Adjust", "attribution", "EU"),
    "react-native-branch": ("Branch", "attribution", "US"),
    "onetrust": ("OneTrust", "consent management", "-"),
    "cookieconsent": ("cookieconsent", "consent management", "-"),
}

MANIFESTS = ["package.json", "requirements.txt", "pyproject.toml", "Pipfile", "Podfile", "Package.swift",
             "build.gradle", "build.gradle.kts", "pubspec.yaml", "go.mod", "Gemfile", "composer.json", "Cargo.toml"]
CONFIG_HINTS = {
    "vercel.json": "Vercel", "wrangler.toml": "Cloudflare Workers", "wrangler.jsonc": "Cloudflare Workers",
    "wrangler.json": "Cloudflare Workers", "netlify.toml": "Netlify", "fly.toml": "Fly.io",
    "firebase.json": "Firebase", "app.yaml": "Google App Engine", "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose", "serverless.yml": "Serverless Framework",
    "amplify.yml": "AWS Amplify", "render.yaml": "Render", "railway.json": "Railway",
    "supabase/config.toml": "Supabase local config", "Procfile": "Heroku-style",
}
GOV_DOCS = ["privacy", "retention", "ropa", "records-of-processing", "dpia", "impact-assessment", "incident",
            "breach", "security.md", "dpa", "data-processing", "subprocessor", "sub-processor", "scc", "transfer"]
REGION_RE = re.compile(r"""(?i)\b(region|regions|location|primary_region|aws_region)\b["']?\s*[:=]\s*\[?\s*["']?([a-z0-9-]{3,30})""")
ENV_NAME_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=", re.M)
IOS_PERMS = re.compile(r"<key>(NS[A-Za-z]+UsageDescription)</key>")
ANDROID_PERMS = re.compile(r'android\.permission\.([A-Z_]+)')


def walk(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for f in fns:
            yield os.path.join(dp, f)


def read(p, limit=2_000_000):
    try:
        if os.path.getsize(p) > limit:
            return ""
        with open(p, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def main():
    root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
    rel = lambda p: os.path.relpath(p, root)
    out = {"languages": {}, "manifests": [], "hosting_hints": [], "services": {}, "region_hints": [],
           "env_var_names": set(), "ios_permissions": set(), "android_permissions": set(),
           "governance_docs": [], "orm_schema_files": [], "migration_dirs": set(), "locales": set(),
           "ci": [], "iac": []}
    ext_lang = {".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
                ".py": "Python", ".swift": "Swift", ".kt": "Kotlin", ".java": "Java", ".dart": "Dart",
                ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".rs": "Rust", ".cs": "C#", ".vue": "Vue",
                ".svelte": "Svelte", ".sql": "SQL", ".tf": "Terraform"}
    for p in walk(root):
        r = rel(p)
        low = r.lower()
        base = os.path.basename(p)
        ext = os.path.splitext(p)[1].lower()
        if ext in ext_lang:
            out["languages"][ext_lang[ext]] = out["languages"].get(ext_lang[ext], 0) + 1
        if base in MANIFESTS:
            out["manifests"].append(r)
            text = read(p).lower()
            for key, (name, cat, loc) in SERVICES.items():
                if key in text:
                    s = out["services"].setdefault(name, {"category": cat, "typical_location": loc, "evidence": []})
                    if len(s["evidence"]) < 5 and r not in s["evidence"]:
                        s["evidence"].append(r)
        for cfg, label in CONFIG_HINTS.items():
            if low.endswith(cfg.lower()):
                out["hosting_hints"].append({"file": r, "platform": label})
        if ext in (".tf", ".yml", ".yaml", ".toml", ".json", ".jsonc") or base.startswith(".env"):
            text = read(p, 500_000)
            for m in REGION_RE.finditer(text):
                out["region_hints"].append({"file": r, "key": m.group(1), "value": m.group(2)})
            if ext == ".tf":
                out["iac"].append(r)
        if base.startswith(".env") or base in ("env.example", "example.env"):
            for m in ENV_NAME_RE.finditer(read(p, 200_000)):
                out["env_var_names"].add(m.group(1))
        if base == "Info.plist":
            out["ios_permissions"].update(IOS_PERMS.findall(read(p)))
        if base == "AndroidManifest.xml":
            out["android_permissions"].update(ANDROID_PERMS.findall(read(p)))
        if base in ("schema.prisma",) or low.endswith((".xcdatamodel/contents", "models.py")) or "/entities/" in low \
                or low.endswith(("schema.ts", "schema.sql", "firestore.rules", "storage.rules")):
            out["orm_schema_files"].append(r)
        if "/migrations/" in low or low.startswith("migrations/") or "supabase/migrations" in low:
            out["migration_dirs"].add(os.path.dirname(r))
        if re.search(r"(^|/)(locales?|i18n|lang|translations)(/|$)", low) or re.search(r"(^|/)ar([-_][a-z]+)?\.(json|ya?ml|po|strings|arb)$", low) \
                or low.endswith(("ar.lproj/localizable.strings", "values-ar/strings.xml")):
            out["locales"].add(r)
        if low.startswith(".github/workflows/") or base in (".gitlab-ci.yml", "bitbucket-pipelines.yml", "dependabot.yml", "renovate.json"):
            out["ci"].append(r)
        if ext in (".md", ".mdx", ".txt", ".pdf", ".docx", ".html", ".tsx", ".jsx", "") and any(d in low for d in GOV_DOCS):
            if len(out["governance_docs"]) < 60:
                out["governance_docs"].append(r)
    out["has_gitignore"] = os.path.isfile(os.path.join(root, ".gitignore"))
    out["public_dirs"] = [d for d in ("public", "static", "www", "assets/public") if os.path.isdir(os.path.join(root, d))]
    try:
        import subprocess
        tracked = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, timeout=60).stdout.splitlines()
        out["tracked_env_files"] = [t for t in tracked if re.search(r"(^|/)\.env($|\.)", t) and not re.search(r"\.(example|sample|template)$", t)]
        out["tracked_data_dumps"] = [t for t in tracked if t.lower().endswith((".sql", ".dump", ".bak", ".sqlite", ".sqlite3", ".db"))][:50]
    except (OSError, subprocess.TimeoutExpired):
        out["tracked_env_files"] = out["tracked_data_dumps"] = "git unavailable"
    for k in ("env_var_names", "ios_permissions", "android_permissions", "migration_dirs", "locales"):
        out[k] = sorted(out[k])
    out["has_arabic_locale_hint"] = any(re.search(r"(^|[/_.-])ar([/_.-]|$)", l.lower()) for l in out["locales"])
    out["note"] = ("Service detection is by dependency name; confirm with imports and actual data sent. "
                   "'typical_location' is a default, not verified — check account/project settings.")
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
