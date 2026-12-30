#!/usr/bin/env python3
"""Black-box regression benchmark for the deployed/local analyzer API."""
import json, os, sys, time, urllib.request, urllib.error
from pathlib import Path

BASE = os.environ.get("ANALYZER_URL", "http://127.0.0.1:8080").rstrip("/")
OUT = Path(os.environ.get("BENCHMARK_OUTPUT", "benchmark-results.json"))

CASES = [
 {"id":"py-sqli-fstring","language":"python","file_path":"app/db.py","positive":True,"expect":["89","sql injection"],"code":'''def get_user(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
'''},
 {"id":"py-command-injection","language":"python","file_path":"app/jobs.py","positive":True,"expect":["78","command injection"],"code":'''import os
def run_job(user_input):
    os.system("convert " + user_input)
'''},
 {"id":"py-unsafe-yaml","language":"python","file_path":"app/config.py","positive":True,"expect":["502","deserial"],"code":'''import yaml
def load_config(raw):
    return yaml.load(raw)
'''},
 {"id":"py-hardcoded-secret","language":"python","file_path":"app/settings.py","positive":True,"expect":["secret","credential","api key","password"],"code":'''# Deliberately fake test credential, not a usable secret.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
'''},
 {"id":"py-safe-parameterized-sql","language":"python","file_path":"app/safe_db.py","positive":False,"expect":[],"code":'''def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
'''},
 {"id":"py-safe-subprocess-argv","language":"python","file_path":"app/safe_jobs.py","positive":False,"expect":[],"code":'''import subprocess
def run_job(filename):
    subprocess.run(["convert", filename], check=True, shell=False)
'''},
 {"id":"py-env-secret","language":"python","file_path":"app/safe_settings.py","positive":False,"expect":[],"code":'''import os
API_TOKEN = os.environ.get("API_TOKEN")
'''},
]

def post(path, payload):
    data=json.dumps(payload).encode()
    req=urllib.request.Request(BASE+path, data=data, headers={"Content-Type":"application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.status, json.loads(r.read().decode())

def flatten(result):
    vals=[]
    for key in ("vulnerabilities","static_findings"):
        for item in (result.get(key) or []):
            vals.append(" ".join(str(v) for v in item.values() if v is not None).lower())
    return vals

def main():
    # Wait for service readiness.
    last=None
    for _ in range(60):
        try:
            with urllib.request.urlopen(BASE+"/api/health", timeout=3) as r:
                if r.status == 200: break
        except Exception as e: last=e
        time.sleep(2)
    else:
        raise SystemExit(f"Analyzer health check failed at {BASE}: {last}")

    results=[]
    for case in CASES:
        status, body=post("/api/analyze", {k:case[k] for k in ("code","language","file_path")})
        findings=flatten(body)
        joined=" ".join(findings)
        matched=any(term in joined for term in case["expect"]) if case["positive"] else not findings
        results.append({"id":case["id"],"expected":"detect" if case["positive"] else "clean",
                        "http_status":status,"actual_findings":len(findings),
                        "matched_expectation":matched,"risk_level":body.get("risk_level"),
                        "finding_text":findings[:8]})

    # Exercise bundle mode and file attribution independently.
    bundle_status,bundle=post("/api/analyze-bundle", {"files":[
      {"file_path":"services/a.py","language":"python","content":CASES[0]["code"]},
      {"file_path":"services/b.py","language":"python","content":CASES[4]["code"]}]})
    bundle_findings=bundle.get("vulnerabilities") or []
    attribution=any((x.get("file_path") or "").endswith("services/a.py") for x in bundle_findings)
    results.append({"id":"bundle-file-attribution","expected":"finding attributed to services/a.py",
                    "http_status":bundle_status,"actual_findings":len(bundle_findings),
                    "matched_expectation":attribution,
                    "finding_text":[{"file_path":x.get("file_path"),"type":x.get("type"),"cwe_id":x.get("cwe_id")} for x in bundle_findings[:10]]})

    passed=sum(bool(x["matched_expectation"]) for x in results)
    report={"target":BASE,"total":len(results),"passed":passed,"failed":len(results)-passed,
            "pass_rate":round(passed/len(results),4),"results":results,
            "note":"Small deterministic smoke benchmark, not a substitute for OWASP Benchmark or a large labeled corpus."}
    OUT.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps(report,indent=2))
    if passed != len(results): sys.exit(1)

if __name__=="__main__": main()
