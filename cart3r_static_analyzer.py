#!/usr/bin/env python3
"""CART3R Static Security Analyzer 3.0 - offline source review."""
import hashlib, json, re, os
from pathlib import Path
from datetime import datetime, timezone

RULES = [
    ("JS001", r"\beval\s*\(", "Dynamic evaluation", "Avoid evaluating untrusted strings; use explicit parsing."),
    ("JS002", r"\bnew\s+Function\s*\(", "Dynamic function construction", "Replace dynamic code generation with explicit functions."),
    ("JS003", r"\b(?:innerHTML|outerHTML)\s*=", "HTML assignment", "Prefer textContent for text or a trusted HTML sanitizer."),
    ("JS004", r"\bdangerouslySetInnerHTML\b", "Raw React HTML rendering", "Review whether HTML is trusted and sanitized."),
    ("JS005", r"\bdocument\.write\s*\(", "Document write", "Use safe DOM construction instead."),
    ("JS006", r"\b(?:localStorage|sessionStorage)\.setItem\s*\(", "Browser storage write", "Avoid storing credentials or sensitive data in browser storage."),
]
MAX_BYTES = 10 * 1024 * 1024
MAX_MATCHES = 100
EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

def inspect_source(source, name):
    findings = []
    for rule, pattern, title, advice in RULES:
        for i, match in enumerate(re.finditer(pattern, source)):
            if i >= MAX_MATCHES:
                break
            findings.append({
                "rule": rule, "file": name, "line": source.count("\n", 0, match.start()) + 1,
                "offset": match.start(), "title": title, "status": "REVIEW",
                "recommendation": advice
            })
    return findings

def inspect_headers(path):
    headers = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    findings = []
    for header in ("content-security-policy", "x-content-type-options", "referrer-policy"):
        if header not in headers:
            findings.append({"rule": "HDR", "file": "headers/response.txt", "line": 0,
                             "title": "Missing " + header, "status": "INFO",
                             "recommendation": "Review applicability to this response type."})
    return findings

def scan(root):
    result = {"version": "3.0", "created": datetime.now(timezone.utc).isoformat(),
              "files": [], "findings": [], "errors": [], "confirmed_vulnerabilities": 0}
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", "reports", "__pycache__"})
        for filename in sorted(files):
            path = Path(base) / filename
            if path.is_symlink() or path.suffix.lower() not in EXTENSIONS:
                continue
            name = path.relative_to(root).as_posix()
            try:
                if path.stat().st_size > MAX_BYTES:
                    result["errors"].append({"file": name, "error": "File exceeds 10 MiB limit"})
                    continue
                data = path.read_bytes()
                matches = inspect_source(data.decode("utf-8", errors="replace"), name)
                result["files"].append({"file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                        "matches": len(matches)})
                result["findings"].extend(matches)
            except OSError as exc:
                result["errors"].append({"file": name, "error": str(exc)})
    headers = root / "headers" / "response.txt"
    if headers.is_file() and not headers.is_symlink():
        try:
            if headers.stat().st_size <= MAX_BYTES:
                result["findings"].extend(inspect_headers(headers))
        except OSError as exc:
            result["errors"].append({"file": "headers/response.txt", "error": str(exc)})
    return result

def save_report(result, output):
    output.mkdir(parents=True, exist_ok=True)
    (output / "static_analysis.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# CART3R Static Security Analysis", "",
             "Offline heuristic review. Matches are not confirmed vulnerabilities.",
             "Files inspected: " + str(len(result["files"])),
             "Review observations: " + str(len(result["findings"])),
             "Errors/skips: " + str(len(result["errors"])), "",
             "| Rule | File | Line | Observation | Status |",
             "|---|---|---:|---|---|"]
    def cell(value):
        return str(value).replace("|", "&#124;").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")
    for finding in result["findings"]:
        lines.append("| " + " | ".join(cell(finding[k]) for k in ("rule", "file", "line", "title", "status")) + " |")
    lines.extend(["", "## Review guidance",
                  "Check each observation in context. Library code, comments and minified bundles can produce false positives.",
                  "Validate changes using owned code and local test fixtures. No network requests are made."])
    (output / "static_analysis.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

def self_test():
    sample = 'const node = document.createElement("div");\nnode.innerHTML = userText;'
    assert any(f["rule"] == "JS003" and f["line"] == 2 for f in inspect_source(sample, "fixture.js"))
    assert not inspect_source('node.textContent = userText;', "safe.js")
    print("Local fixture checks passed.")

def main():
    print("CART3R STATIC SECURITY ANALYZER v3.0")
    print("Offline review | No network requests")
    self_test()
    raw = input("Local project/recon folder > ").strip()
    if not raw:
        print("No folder supplied.")
        return
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        print("Invalid local directory.")
        return
    result = scan(root)
    output = root / "reports"
    save_report(result, output)
    print("Files:", len(result["files"]))
    print("Observations:", len(result["findings"]))
    print("Errors/skips:", len(result["errors"]))
    print("Confirmed vulnerabilities: not established")
    print("Reports:", output)

if __name__ == "__main__":
    main()
