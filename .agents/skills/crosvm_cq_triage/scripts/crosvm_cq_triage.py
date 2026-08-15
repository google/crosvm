#!/usr/bin/env python3
# Copyright 2026 The ChromiumOS Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""
crosvm CQ & Tryjob Failure Triage CLI Tool.
Supports both Upstream (main branch) tryjobs and Downstream (chromeos branch) CQ runs.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

BUILDBUCKET_PRPC = "https://cr-buildbucket.appspot.com/prpc/buildbucket.v2.Builds"
RESULTDB_PRPC = "https://results.api.cr.dev/prpc/luci.resultdb.v1.ResultDB"


def get_luci_token() -> str:
    """Retrieves an authentication token via luci-auth."""
    if not shutil.which("luci-auth"):
        for d in [
            os.environ.get("DEPOT_TOOLS", ""),
            os.path.expanduser("~/depot_tools"),
            os.path.expanduser("~/workspace/depot_tools"),
            "/opt/depot_tools",
        ]:
            if d and os.path.isdir(d):
                os.environ["PATH"] = f"{d}{os.pathsep}{os.environ.get('PATH', '')}"
                if shutil.which("luci-auth"):
                    break

    if not (luci_auth := shutil.which("luci-auth")):
        sys.exit("[!] 'luci-auth' not found. Ensure depot_tools is in PATH.")
    res = subprocess.run([luci_auth, "token"], capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit(
            f"[!] luci-auth error:\n{res.stderr.strip()}\nRun 'luci-auth login' to authenticate."
        )
    return res.stdout.strip()


def _http_json(url: str, token: Optional[str] = None, data: Optional[dict] = None) -> dict:
    headers = {"Accept": "application/json"}
    body = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            content = resp.read().decode("utf-8")
            return json.loads(content[4:] if content.startswith(")]}'") else content)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            sys.exit(
                f"[!] HTTP {e.code} ({e.reason}) for {url}: "
                "Authentication failed or token expired. Run 'luci-auth login'."
            )
        raise RuntimeError(f"HTTP {e.code} ({e.reason}) for {url}") from e


def download_url(url: str, dest_path: str) -> None:
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest_path, "wb") as f:
        shutil.copyfileobj(resp, f)


def parse_target(target: str) -> dict:
    """Parses target URL, Change ID, or Build ID."""
    t = target.strip().rstrip("/")
    # LUCI build or test results URL
    if m := re.search(r"ci\.chromium\.org/(?:ui/p/.+?/b?(\d+)|b/(\d+))", t):
        test_filter = None
        if em := re.search(r"ExactID:([^\s+&]+)", urllib.parse.unquote(t)):
            test_filter = re.escape(em.group(1))
        return {"type": "build", "id": m.group(1) or m.group(2), "test_filter": test_filter}

    # Gerrit URL or raw CL number / patchset
    if m := re.search(r"(?:crrev\.com/[ci]/|/\+/|/changes/|^)(\d+)(?:/(\d+))?$", t):
        num, ps = m.group(1), m.group(2)
        if len(num) >= 18 and not ps:
            return {"type": "build", "id": num, "test_filter": None}
        host = (
            "chrome-internal-review.googlesource.com"
            if "chrome-internal" in t
            else "chromium-review.googlesource.com"
        )
        return {
            "type": "cl",
            "host": host,
            "change": int(num),
            "ps": int(ps) if ps else None,
        }

    if re.match(r"^I[0-9a-fA-F]{40}$", t):
        return {"type": "cl", "host": "chromium-review.googlesource.com", "change": t, "ps": None}

    sys.exit(f"[!] Unrecognized target: {target}")


def fetch_cl_info(host: str, change_id: Any) -> Dict[str, Any]:
    data = _http_json(f"https://{host}/changes/{change_id}/detail?o=ALL_REVISIONS")
    revs = data.get("revisions", {}).values()
    return {
        "change_id": data.get("_number", change_id),
        "host": host,
        "project": data.get("project", ""),
        "branch": data.get("branch", ""),
        "subject": data.get("subject", ""),
        "status": data.get("status", ""),
        "owner": data.get("owner", {}).get("name") or data.get("owner", {}).get("email", ""),
        "all_ps": sorted([r["_number"] for r in revs], reverse=True),
    }


def search_cl_builds(token: str, cl: dict, patchset: int) -> List[dict]:
    predicate: Dict[str, Any] = {
        "gerritChanges": [
            {
                "host": cl["host"],
                "project": cl["project"],
                "change": str(cl["change_id"]),
                "patchset": patchset,
            }
        ]
    }
    if cl["project"] == "chromiumos/platform/crosvm":
        predicate["builder"] = {
            "project": "chromeos",
            "bucket": "cq",
            "builder": "cq-orchestrator",
        }
    resp = _http_json(
        f"{BUILDBUCKET_PRPC}/SearchBuilds", token, {"predicate": predicate, "pageSize": 50}
    )
    return resp.get("builds", [])


def triage_upstream(token: str, cl: dict, builds: List[dict], log_dir: str) -> None:
    print(f"=== UPSTREAM TRYJOBS: CL {cl['change_id']} ({cl['project']}@{cl['branch']}) ===")
    print(f"Subject: {cl['subject']} | Owner: {cl['owner']} | Status: {cl['status']}")
    print(f"Gerrit:  https://{cl['host']}/c/{cl['project']}/+/{cl['change_id']}\n")

    failed_builds = [b for b in builds if b.get("status") in ("FAILURE", "INFRA_FAILURE")]
    for b in builds:
        builder = b.get("builder", {}).get("builder", "unknown")
        print(f"  - {builder:20s}: {b.get('status')} (ID: {b.get('id')})")

    if not failed_builds:
        print("\nAll tryjobs completed successfully!")
        return

    print(f"\nFailed Tryjob Details ({len(failed_builds)}):")
    for fb in failed_builds:
        bid = fb.get("id")
        builder = fb.get("builder", {}).get("builder", "unknown")
        b_details = _http_json(
            f"{BUILDBUCKET_PRPC}/GetBuild", token, {"id": str(bid), "fields": "steps"}
        )
        target_dir = os.path.join(log_dir, str(bid))
        os.makedirs(target_dir, exist_ok=True)

        for step in b_details.get("steps", []):
            if step.get("status") in ("FAILURE", "INFRA_FAILURE"):
                s_name = step.get("name", "step")
                logs = step.get("logs", [])
                log_obj = next(
                    (l for l in logs if l.get("name") in ("stderr", "stdout")),
                    logs[0] if logs else None,
                )
                if log_obj and log_obj.get("viewUrl"):
                    url = log_obj["viewUrl"]
                    raw_url = url if url.endswith("?format=raw") else url + "?format=raw"
                    dest = os.path.join(target_dir, f"{re.sub(r'[^\w\-.]', '_', s_name)}.log")
                    try:
                        download_url(raw_url, dest)
                        print(
                            f"  - [{builder}] {s_name} -> {dest} ({os.path.getsize(dest)/1024:.1f} KB)"
                        )
                    except Exception as e:
                        print(f"  [!] Failed downloading log for {s_name}: {e}")


def triage_downstream(
    token: str, cl: Optional[dict], build_id: str, test_filter: Optional[str], log_dir: str
) -> None:
    build = _http_json(
        f"{BUILDBUCKET_PRPC}/GetBuild",
        token,
        {"id": str(build_id), "fields": "id,builder,status,summaryMarkdown"},
    )
    builder = build.get("builder", {})
    summary = build.get("summaryMarkdown", "")

    print(f"=== DOWNSTREAM CQ REPORT: Build {build_id} ===")
    if cl:
        print(f"CL:      {cl['change_id']} ({cl['subject']})")
        print(f"Gerrit:  https://{cl['host']}/c/{cl['project']}/+/{cl['change_id']}")
    print(
        f"Builder: {builder.get('project')}/{builder.get('bucket')}/{builder.get('builder')} ({build.get('status')})"
    )
    print(f"LUCI:    https://ci.chromium.org/b/{build_id}\n")

    if "failed compilation" in summary:
        print(f"### Compilation Failure Detected:\n{summary}\n")

    inv = f"invocations/build-{build_id}"
    req_body: Dict[str, Any] = {"invocations": [inv], "pageSize": 1000}
    if test_filter:
        req_body["predicate"] = {"testIdRegexp": test_filter}

    all_results = []
    page_token = ""
    for _ in range(10):
        if page_token:
            req_body["pageToken"] = page_token
        try:
            res_data = _http_json(f"{RESULTDB_PRPC}/QueryTestResults", token, req_body)
            results = res_data.get("testResults", [])
            all_results.extend(results)
            page_token = res_data.get("nextPageToken")
            if not page_token or not results:
                break
        except Exception:
            break

    failed = [r for r in all_results if r.get("status") in ("FAIL", "CRASH", "ABORT")]
    print(f"ResultDB: {len(all_results)} tests queried, {len(failed)} failures.")

    if not failed:
        if summary:
            print(f"Build Summary:\n{summary[:1500]}")
        return

    # Breakdown by test & board & fixture
    by_test: Dict[str, List[str]] = {}
    fixtures: Dict[str, int] = {}
    for r in failed:
        tid = r.get("testId", "unknown")
        board = r.get("variant", {}).get("def", {}).get("board", "unknown")
        by_test.setdefault(tid, []).append(board)
        err = r.get("failureReason", {}).get("primaryErrorMessage", "")
        if m := re.search(r"\[Fixture failure\]\s*([^:]+)", err):
            fixtures[m.group(1)] = fixtures.get(m.group(1), 0) + 1

    all_boards = sorted(set(b for boards in by_test.values() for b in boards))
    print(
        f"\nScope: {len(failed)} failures across {len(all_boards)} boards ({', '.join(all_boards)})"
    )
    if fixtures:
        print("Systematic Fixture Failures:")
        for fix, cnt in sorted(fixtures.items(), key=lambda x: x[1], reverse=True):
            print(f"  - {fix}: {cnt} instances")

    print("\nTop Failed Tests:")
    for tid, boards in sorted(by_test.items(), key=lambda x: len(x[1]), reverse=True)[:8]:
        print(f"  - {tid}: {len(boards)} failures (boards: {', '.join(set(boards[:6]))})")

    # Representative failure
    rep = failed[0]
    rep_name = rep.get("name", "")
    primary_err = rep.get("failureReason", {}).get("primaryErrorMessage", "")
    print(
        f"\nRepresentative Failure: {rep.get('testId')} on {rep.get('variant', {}).get('def', {}).get('board')}"
    )
    if primary_err:
        print(f"  Error: {primary_err}")

    target_dir = os.path.join(log_dir, str(build_id))
    os.makedirs(target_dir, exist_ok=True)

    # Query artifacts under test result and parent invocation
    arts: Dict[str, str] = {}
    for parent in [rep_name, rep_name.split("/tests/")[0]]:
        try:
            resp = _http_json(
                f"{RESULTDB_PRPC}/ListArtifacts", token, {"parent": parent, "pageSize": 1000}
            )
            for a in resp.get("artifacts", []):
                arts[a.get("artifactId", "")] = a.get("name", "")
        except Exception:
            pass

    for pattern, out_name in [
        ("log.txt", "log.txt"),
        ("logcat", "logcat.txt"),
        ("messages-arcvm", "messages-arcvm"),
        ("dmesg", "dmesg.txt"),
        ("messages", "messages-host"),
    ]:
        match = next((v for k, v in arts.items() if pattern in k.lower()), None)
        if match:
            try:
                fetch_url = _http_json(f"{RESULTDB_PRPC}/GetArtifact", token, {"name": match}).get(
                    "fetchUrl"
                )
                if fetch_url:
                    dest = os.path.join(target_dir, out_name)
                    download_url(fetch_url, dest)
                    print(
                        f"  - Downloaded {out_name} -> {dest} ({os.path.getsize(dest)/(1024*1024):.2f} MB)"
                    )
            except Exception as e:
                print(f"  [!] Failed {out_name}: {e}")


def main():
    parser = argparse.ArgumentParser(description="crosvm CQ & Tryjob Triage Tool")
    sub = parser.add_subparsers(dest="command", required=True)
    p_triage = sub.add_parser("triage", help="Triage CL or LUCI build URL")
    p_triage.add_argument("target", help="Gerrit CL URL/ID or LUCI build URL")
    p_triage.add_argument("--test", help="Test ID regex filter", default=None)
    p_triage.add_argument("--download-dir", help="Directory to save logs", default=None)

    p_list = sub.add_parser("list-builds", help="List builds for CL")
    p_list.add_argument("target", help="Gerrit CL URL or ID")

    args = parser.parse_args()
    token = get_luci_token()
    info = parse_target(args.target)

    if args.command == "list-builds":
        if info["type"] == "build":
            sys.exit("[!] 'list-builds' requires a Gerrit CL target, not a build ID.")
        cl = fetch_cl_info(info["host"], info["change"])
        patchsets = [info["ps"]] if info.get("ps") else cl["all_ps"]
        builds, used_ps = [], patchsets[0] if patchsets else 1
        for ps in patchsets:
            if builds := search_cl_builds(token, cl, ps):
                used_ps = ps
                break
        print(
            f"Found {len(builds)} builds for CL {cl['change_id']} ({cl['project']}, patchset {used_ps}):"
        )
        for b in builds:
            print(
                f"  - {b.get('builder', {}).get('builder')}: {b.get('status')} (ID: {b.get('id')})"
            )
        return

    log_dir = args.download_dir or os.path.join(
        tempfile.gettempdir(), f"crosvm_cq_triage_{os.environ.get('USER', 'user')}"
    )

    if info["type"] == "build":
        triage_downstream(token, None, info["id"], args.test or info.get("test_filter"), log_dir)
        return

    cl = fetch_cl_info(info["host"], info["change"])
    patchsets = [info["ps"]] if info.get("ps") else cl["all_ps"]
    builds = []
    for ps in patchsets:
        if builds := search_cl_builds(token, cl, ps):
            break

    if not builds:
        sys.exit(f"[!] No builds found for CL {cl['change_id']}")

    if cl["project"] == "crosvm/crosvm" or cl["branch"] == "main":
        triage_upstream(token, cl, builds, log_dir)
    else:
        target_b = next(
            (
                b
                for b in builds
                if b.get("status") == "FAILURE"
                and b.get("builder", {}).get("builder") == "cq-orchestrator"
            ),
            builds[0],
        )
        triage_downstream(token, cl, target_b.get("id"), args.test, log_dir)


if __name__ == "__main__":
    main()
