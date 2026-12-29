#!/usr/bin/env python3
"""Record of how the Gemini model trials in this directory were produced.

Sends instruction.md + environment/minifs.py to a Gemini model, asks for
the complete fixed file, and saves the raw reply to trials/<model>-raw.md.
Included as a run record for reproducibility; the trial outputs already in
this directory are the scored artifacts.

Usage:
    GEMINI_API_KEY=<key> python3 trials/run_gemini_trial.py <model>
"""
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

base = pathlib.Path(__file__).resolve().parent.parent
instruction = (base / "instruction.md").read_text()
starter = (base / "environment" / "minifs.py").read_text()
prompt = (
    instruction
    + "\n\nHere is the starter `minifs.py`. Return the complete fixed file "
    "as a single ```python code block, nothing else.\n\n```python\n"
    + starter
    + "\n```"
)
model = sys.argv[1]
api_key = os.environ.get("GEMINI_API_KEY")
if not api_key:
    print("set GEMINI_API_KEY in the environment first", file=sys.stderr)
    sys.exit(2)
body = {
    "contents": [{"parts": [{"text": prompt}]}],
    "generationConfig": {"maxOutputTokens": 16384, "temperature": 0.2},
}
req = urllib.request.Request(
    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
    data=json.dumps(body).encode(),
    method="POST",
    headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
)
try:
    with urllib.request.urlopen(req, timeout=300) as r:
        out = json.loads(r.read().decode())
except urllib.error.HTTPError as e:
    print("HTTP", e.code, e.read().decode(errors="replace")[:500])
    sys.exit(1)
text = "".join(
    p.get("text", "")
    for c in out.get("candidates", [])
    for p in c.get("content", {}).get("parts", [])
)
(base / "trials" / f"{model}-raw.md").write_text(text)
print(
    "chars:", len(text),
    "finish:", [c.get("finishReason") for c in out.get("candidates", [])],
)
