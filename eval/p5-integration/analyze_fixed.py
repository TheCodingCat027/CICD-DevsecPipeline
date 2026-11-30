#!/usr/bin/env python3
"""Quick analysis of fixed app findings."""
import json
from pathlib import Path

data = json.loads(Path("eval/p5-integration/findings-fixed.json").read_text())
findings = data if isinstance(data, list) else data["findings"]

print("=== Fixed App Findings by Stage ===")
from collections import Counter
by_stage = Counter(f["stage"] for f in findings)
for s, n in sorted(by_stage.items()):
    print(f"  {s}: {n}")

print("\n=== Secrets findings ===")
for f in findings:
    if f["stage"] == "secrets":
        print(f"  {f['rule_id']}: {f['message'][:90]}")
        print(f"    file: {f.get('file','?')}, line: {f.get('line','?')}")

print("\n=== Critical findings ===")
for f in findings:
    if f["severity"] == "Critical":
        print(f"  {f['stage']}/{f['rule_id']}: {f['message'][:70]}")

print("\n=== High findings ===")
for f in findings:
    if f["severity"] == "High":
        print(f"  {f['stage']}/{f['rule_id']}: {f['message'][:70]}")
