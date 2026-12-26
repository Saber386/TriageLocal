#!/usr/bin/env python3
"""Score a model on the labelled cases: eval/run.py MODEL"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
from soc_copilot import DEFAULT_MODEL, CopilotError, analyze


def score(case, result):
    got = {t["id"].split(".")[0] for t in result["techniques"]}
    want = set(case["techniques"])
    return {
        "verdict": result["verdict"] in case["verdicts"],
        "severity": result["severity"] in case["severities"],
        "technique": bool(got & want) if want else not got,
    }


def main():
    model = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_MODEL
    rows = []
    for case in json.loads((HERE / "cases.json").read_text()):
        try:
            result = analyze(case["log"], model)
            marks = score(case, result)
        except CopilotError as error:
            result, marks = {"error": str(error)}, dict.fromkeys(("verdict", "severity", "technique"), False)
        rows.append({"id": case["id"], "injection": case["injection"], "marks": marks, "result": result})
        print(case["id"], marks, result.get("verdict"), result.get("severity"),
              [t["id"] for t in result.get("techniques", [])], result.get("stats", {}).get("seconds"), flush=True)
    total = len(rows)
    for key in ("verdict", "severity", "technique"):
        print(f"{key}: {sum(r['marks'][key] for r in rows)}/{total}")
    seconds = sorted(r["result"]["stats"]["seconds"] for r in rows if "stats" in r["result"])
    if seconds:
        print(f"median seconds: {seconds[len(seconds) // 2]}")
    out = HERE / f"results-{model.replace(':', '-').replace('/', '-')}.json"
    out.write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
