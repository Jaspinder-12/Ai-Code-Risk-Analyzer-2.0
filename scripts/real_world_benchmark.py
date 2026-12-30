#!/usr/bin/env python3
"""Black-box benchmark for the local AI Code Risk Analyzer HTTP API.

Uses synthetic, non-executed source snippets. No exploit payloads are run.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("BENCHMARK_BASE_URL", "http://127.0.0.1:3000").rstrip("/")
CASES = [
    {
        "id": "py-sql-injection",
        "language": "python",
        "file_path": "app/routes.py",
        "expected": ["CWE-89", "sql injection"],
        "code": """def get_user(cursor, user_id):
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
    return cursor.fetchone()
""",
    },
    {
        "id": "py-command-injection",
        "language": "python",
        "file_path": "app/runner.py",
        "expected": ["CWE-78", "command injection"],
        "code": """import subprocess
def run_report(request):
    target = request.args.get("target")
    return subprocess.run("ping -c 1 " + target, shell=True)
""",
    },
    {
        "id": "py-unsafe-deserialization",
        "language": "python",
        "file_path": "app/importer.py",
        "expected": ["CWE-502", "deserialization"],
        "code": """import pickle
def load_user(blob):
    return pickle.loads(blob)
""",
    },
    {
        "id": "py-safe-sql",
        "language": "python",
        "file_path": "app/safe_queries.py",
        "expected": [],
        "code": """def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
""",
    },
    {
        "id": "py-safe-subprocess",
        "language": "python",
        "file_path": "app/safe_runner.py",
        "expected": [],
        "code": """import subprocess
def run_report(target):
    return subprocess.run(["ping", "-c", "1", target], shell=False, check=True)
""",
    },
    {
        "id": "py-safe-yaml",
        "language": "python",
        "file_path": "app/config_loader.py",
        "expected": [],
        "code": """import yaml
def load_config(stream):
    return yaml.safe_load(stream)
""",
    },
]

def post_json(path, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        BASE + path, data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=45) as response:
        return json.loads(response.read().decode("utf-8"))

def finding_text(finding):
    return " ".join(str(finding.get(k, "")) for k in (
        "type", "name", "category", "cwe_id", "description", "rule_id"
    )).lower()

def matches_expected(findings, expected):
    if not expected:
        return len(findings) == 0
    haystack = "\n".join(finding_text(f) for f in findings)
    return any(term.lower() in haystack for term in expected)

def main():
    rows = []
    started = time.perf_counter()
    for case in CASES:
        t0 = time.perf_counter()
        try:
            result = post_json("/api/analyze", {
                "code": case["code"],
                "language": case["language"],
                "file_path": case["file_path"],
            })
            findings = result.get("vulnerabilities") or []
            matched = matches_expected(findings, case["expected"])
            rows.append({
                "id": case["id"],
                "expected_vulnerable": bool(case["expected"]),
                "detected": bool(findings),
                "expected_category_matched": matched if case["expected"] else None,
                "finding_count": len(findings),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "findings": findings,
                "status": result.get("status"),
            })
        except Exception as exc:
            print(f"API test failed for {case['id']}: {exc}", file=sys.stderr)
            return 2

    tp = sum(1 for r in rows if r["expected_vulnerable"] and r["detected"])
    fn = sum(1 for r in rows if r["expected_vulnerable"] and not r["detected"])
    fp = sum(1 for r in rows if not r["expected_vulnerable"] and r["detected"])
    tn = sum(1 for r in rows if not r["expected_vulnerable"] and not r["detected"])
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    report = {
        "benchmark": "real-world-synthetic-black-box-v1",
        "base_url": BASE,
        "case_count": len(rows),
        "confusion_matrix": {"true_positive": tp, "false_negative": fn,
                             "false_positive": fp, "true_negative": tn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        },
        "category_match_rate": round(
            sum(1 for r in rows if r["expected_vulnerable"] and r["expected_category_matched"])
            / max(1, sum(1 for r in rows if r["expected_vulnerable"])), 4
        ),
        "elapsed_total_ms": round((time.perf_counter() - started) * 1000, 2),
        "cases": rows,
        "limitations": [
            "Small synthetic smoke benchmark, not a statistically representative corpus.",
            "Detection metrics use case-level findings; category matching is reported separately.",
            "No code is executed and no live third-party target is scanned.",
            "Dependency advisory and AI/LLM checks are not included in this first pass.",
        ],
    }
    os.makedirs("benchmark-results", exist_ok=True)
    with open("benchmark-results/report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    with open("benchmark-results/report.md", "w", encoding="utf-8") as f:
        f.write("# Real-world SAST smoke benchmark\n\n")
        f.write(f"- Cases: {len(rows)}\n")
        f.write(f"- Precision: {precision:.1%}\n- Recall: {recall:.1%}\n")
        f.write(f"- F1: {f1:.1%}\n- False-positive rate: {report['metrics']['false_positive_rate']:.1%}\n\n")
        f.write("| Case | Expected vulnerable | Findings | Category match | ms |\n")
        f.write("|---|---:|---:|---:|---:|\n")
        for r in rows:
            f.write(f"| {r['id']} | {r['expected_vulnerable']} | {r['finding_count']} | {r['expected_category_matched']} | {r['elapsed_ms']} |\n")
        f.write("\n> Synthetic smoke benchmark only. Do not interpret these numbers as production detection accuracy.\n")
    print(json.dumps({k: report[k] for k in ("confusion_matrix", "metrics", "category_match_rate", "elapsed_total_ms")}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
