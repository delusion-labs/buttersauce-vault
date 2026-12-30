#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
ui=${BSV_UI_DIR:-"$root/apps/bsv-desktop/ui"}

python3 - "$ui" <<'PY'
import pathlib
import re
import sys

ui = pathlib.Path(sys.argv[1])
tokens = ui / "tokens.css"
if not tokens.is_file():
    sys.exit("UI design check: tokens.css is missing")

files = sorted(path for path in ui.rglob("*") if path.suffix in {".css", ".html", ".js"} and path.is_file())
errors = []
radius_tokens = dict(re.findall(r"(--radius-[\w-]+)\s*:\s*([^;]+)", tokens.read_text()))
for path in files:
    text = path.read_text()
    relative = path.relative_to(ui)
    if path != tokens and re.search(r"#[0-9a-f]{3,8}(?![\w-])", text, re.I):
        errors.append(f"{relative}: hardcoded hex color outside tokens.css")
    if re.search(r"https?://|@import\b", text, re.I):
        errors.append(f"{relative}: external URL or import")
    if re.search(r"\b(?:linear|radial|conic)-gradient\s*\(", text, re.I):
        errors.append(f"{relative}: gradient")
    if re.search(r"\b(?:eyebrow|stats-grid|stat-card|hero-kpi|card-wrapper)\b", text, re.I):
        errors.append(f"{relative}: banned dashboard pattern")
    if path.suffix != ".css":
        continue
    if re.search(r"box-shadow\s*:\s*(?!none\s*[;}])", text, re.I):
        errors.append(f"{relative}: shadow")
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", text):
        for value in re.findall(r"border(?:-[\w-]+)?-radius\s*:\s*([^;}]+)", body, re.I):
            value = value.strip()
            match = re.fullmatch(r"var\((--radius-[\w-]+)\)", value)
            resolved = radius_tokens.get(match.group(1), "") if match else value
            if resolved == "50%" and selector.strip() == ".status-dot":
                continue
            sizes = re.findall(r"(\d+(?:\.\d+)?)px", resolved)
            if not sizes or re.sub(r"\d+(?:\.\d+)?px|[\s/]", "", resolved) or any(float(size) > 6 for size in sizes):
                errors.append(f"{relative}: invalid radius {value}")

if errors:
    for error in errors:
        print(f"UI design check: {error}", file=sys.stderr)
    sys.exit(1)
print("UI design check: passed")
PY
