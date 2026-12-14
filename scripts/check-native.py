"""Replay the same JSON fixtures against the native OPA data endpoint."""
import json
import sys
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

endpoint = "http://127.0.0.1:8181/v1/data/demo/routing/decision"
fixtures = Path(__file__).resolve().parents[1] / "tests" / "decision-cases.json"
client = build_opener(ProxyHandler({}))
cases = json.loads(fixtures.read_text())
for case in cases:
    req = Request(endpoint, json.dumps({"input": case["input"]}).encode(),
                  headers={"Content-Type":"application/json"})
    with client.open(req, timeout=3) as response:
        result = json.load(response)["result"]
    if result != case["expected"]:
        sys.exit(f"FAIL {case['name']}: {result!r}")
print(f"PASS: native OPA {len(cases)}/{len(cases)} shared fixtures")
