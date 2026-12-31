#!/usr/bin/env bash
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$ROOT/.toolchain/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
CDPATH=''
cd "$ROOT"

echo "==> [security] verify local-only verification (no .github/ directory)"
if [ -e "$ROOT/.github" ]; then
  echo "FAIL: .github directory must not exist (local offline verification only)" >&2
  exit 1
fi

if command -v gitleaks >/dev/null 2>&1; then
  :
else
  echo "FAIL: gitleaks not found in PATH or .toolchain/bin" >&2
  exit 1
fi

if command -v cargo-audit >/dev/null 2>&1; then
  :
else
  echo "FAIL: cargo-audit not found in PATH or .toolchain/bin" >&2
  exit 1
fi

echo "==> [security] gitleaks git scan"
gitleaks git --redact --exit-code 1 --no-banner "$ROOT"

echo "==> [security] gitleaks working-tree dir scan"
gitleaks dir --redact --exit-code 1 --no-banner "$ROOT"

echo "==> [security] cargo audit (Rust dependency advisories)"
cargo audit

if [ -f "$ROOT/pyproject.toml" ] && [ -f "$ROOT/uv.lock" ]; then
  if command -v uv >/dev/null 2>&1; then
    :
  else
    echo "FAIL: uv is required for Python dependency audit" >&2
    exit 1
  fi
  echo "==> [security] pip-audit (locked Python dependencies)"
  TMP_REQ="$(mktemp)"
  trap 'rm -f "$TMP_REQ"' EXIT
  uv export --locked --no-emit-project --all-groups --format requirements-txt -o "$TMP_REQ"
  if command -v pip-audit >/dev/null 2>&1; then
    pip-audit -r "$TMP_REQ" --strict --progress-spinner off
  else
    uvx pip-audit -r "$TMP_REQ" --strict --progress-spinner off
  fi
  rm -f "$TMP_REQ"
  trap - EXIT
fi

echo "==> [security] public-safe repository hygiene & commit metadata check"
python3 -I -B - "$ROOT" <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
lockfiles = {"uv.lock", "Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"}
binary_exts = {".png", ".jpg", ".jpeg", ".webp", ".woff2", ".ttf", ".ico"}

patterns = [
    (
        "private_key_header",
        re.compile("BEG" + "IN (?:OPENSSH|RSA|EC|DSA|PGP|PRIVATE) .*KEY"),
    ),
    (
        "ssh_public_key_blob",
        re.compile(r"\bssh-" + r"(?:ed25519|rsa)\s+AA" + r"AA[0-9A-Za-z+/=]{20,}"),
    ),
    (
        "local_home_path",
        re.compile(
            r"(?:/Users/(?!example\b|alice\b|runner\b)[A-Za-z0-9._-]+/"
            r"|/home/(?!example\b|runner\b|ubuntu\b)[A-Za-z0-9._-]+/)"
        ),
    ),
    (
        "coauthor_trailer",
        re.compile(r"(?im)^\s*(?:co-authored-" + r"by\s*:|generated\s+(?:with|by)\b)"),
    ),
]
ipv4_re = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

def allowed_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4 or any(len(p) > 1 and p.startswith("0") for p in parts):
        return True
    nums = [int(p) for p in parts]
    if any(n < 0 or n > 255 for n in nums):
        return True
    a, b, c, _ = nums
    if a in (0, 127):
        return True
    if (a, b) == (169, 254):
        return True
    if (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}:
        return True
    return False

tracked = subprocess.check_output(["git", "-C", str(root), "ls-files"], text=True).splitlines()
hits: list[str] = []

denylist_terms: list[str] = []
deny_file = os.environ.get("SECURITY_DENYLIST_FILE")
if deny_file and Path(deny_file).is_file():
    denylist_terms = [
        line.strip().lower()
        for line in Path(deny_file).read_text("utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

for rel in tracked:
    p = root / rel
    if not p.is_file() or p.suffix.lower() in binary_exts:
        continue
    text = p.read_text("utf-8", errors="ignore")
    if p.suffix.lower() == ".svg":
        text = re.sub(r"data:font/woff2;base64,[A-Za-z0-9+/=]+", "", text)
    if rel != "scripts/security.sh":
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, rx in patterns:
                if rx.search(line):
                    hits.append(f"{rel}:{lineno}:{label}")
            if p.name not in lockfiles and not rel.startswith("tests/") and "/tests/" not in rel:
                for m in ipv4_re.finditer(line):
                    ip = m.group(0)
                    ctx = line[max(0, m.start() - 24):m.start()].lower()
                    if any(k in ctx for k in ("version", "release", "schema")):
                        continue
                    if not allowed_ip(ip):
                        hits.append(f"{rel}:{lineno}:non_doc_ip:{ip}")
    if denylist_terms:
        low = text.lower()
        for term in denylist_terms:
            if re.search(rf"\b{re.escape(term)}\b", low):
                hits.append(f"{rel}:denylist_match")

# Check commit messages and author emails
emails = subprocess.check_output(["git", "-C", str(root), "log", "--format=%ae", "HEAD"], text=True).splitlines()
bad_emails = sorted({e for e in emails if e != "288492227+pb-commits-it@users.noreply.github.com"})
if bad_emails:
    hits.append(f"git_author_email_mismatch:{bad_emails}")

msgs = subprocess.check_output(["git", "-C", str(root), "log", "--format=%B", "HEAD"], text=True)
for label, rx in patterns:
    if rx.search(msgs):
        hits.append(f"git_commit_msg:{label}")
if denylist_terms:
    low_msgs = msgs.lower()
    for term in denylist_terms:
        if re.search(rf"\b{re.escape(term)}\b", low_msgs):
            hits.append("git_commit_msg:denylist_match")

if hits:
    for h in hits[:30]:
        print(f"FAIL: {h}", file=sys.stderr)
    sys.exit(1)
print("    hygiene & commit-identity check passed (0 issues)")
PY

echo "==> [security] ALL CHECKS PASSED"
