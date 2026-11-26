#!/usr/bin/env python3
"""Detonate personal terminal CLI — fits right before `gh pr checkout`.

Exit codes:
    0 = NO_MALICIOUS_BEHAVIOR_OBSERVED (Low Risk)
    1 = Runtime error, timeout, or INCONCLUSIVE
    2 = SUSPICIOUS_BEHAVIOR_DETECTED (Medium Risk)
    3 = MALICIOUS_BEHAVIOR_CONFIRMED (High/Critical Risk)
    4 = Authentication failure (401) or missing DETONATE_URL / DETONATE_TOKEN
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


def _use_color(no_color: bool) -> bool:
    return (not no_color) and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _api_request(
    base_url: str,
    token: str,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict | list]:
    url = base_url.rstrip("/") + path
    req_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "detonate-cli/1.0",
    }
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.getcode(), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {"detail": exc.reason}
        except json.JSONDecodeError:
            parsed = {"detail": raw or str(exc.reason)}
        return exc.code, parsed


def _stream_sse(base_url: str, token: str, events_path: str, timeout_s: int, on_event) -> None:
    url = base_url.rstrip("/") + events_path
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "text/event-stream",
            "User-Agent": "detonate-cli/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=float(timeout_s + 15)) as resp:
        data_buf: list[str] = []
        while True:
            raw = resp.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_buf:
                    raw_data = "\n".join(data_buf)
                    data_buf.clear()
                    try:
                        on_event(json.loads(raw_data))
                    except json.JSONDecodeError:
                        pass
            elif line.startswith("data:"):
                data_buf.append(line[5:].strip())


def _exit_code_for_verdict(verdict: str | None) -> int:
    if verdict == "NO_MALICIOUS_BEHAVIOR_OBSERVED":
        return 0
    if verdict == "SUSPICIOUS_BEHAVIOR_DETECTED":
        return 2
    if verdict == "MALICIOUS_BEHAVIOR_CONFIRMED":
        return 3
    return 1


def _cmd_health(base_url: str, token: str, as_json: bool) -> int:
    code, body = _api_request(base_url, token, "GET", "/api/v1/health")
    if code == 401:
        print("Unauthorized (401): verify DETONATE_TOKEN.", file=sys.stderr)
        return 4
    if as_json:
        print(json.dumps(body, indent=2))
    else:
        print(f"Health OK={body.get('ok')} | ctrl={body.get('ctrl_sprite')} | chamber={body.get('chamber_sprite')} | github={body.get('github_user')}")
    return 0 if code == 200 and isinstance(body, dict) and body.get("ok") else 1


def _cmd_inbox(base_url: str, token: str, limit: int, as_json: bool) -> int:
    code, body = _api_request(base_url, token, "GET", "/api/v1/inbox")
    if code == 401:
        print("Unauthorized (401): verify DETONATE_TOKEN.", file=sys.stderr)
        return 4
    if code != 200 or not isinstance(body, list):
        print(f"Inbox error ({code}): {body}", file=sys.stderr)
        return 1
    items = body[:limit]
    if as_json:
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print("Inbox empty: no open PRs awaiting review.")
        return 0
    for item in items:
        badge = item.get("last_verdict") or "UNSCANNED"
        print(f"[{badge}] {item['repo_owner']}/{item['repo_name']}#{item['pr_number']}  {item['title']}  ({item['html_url']})")
    return 0


def _cmd_approve(base_url: str, token: str, det_id: str, yes: bool, as_json: bool) -> int:
    code, detail = _api_request(base_url, token, "GET", f"/api/v1/detonations/{det_id}")
    if code == 401:
        return 4
    if code != 200 or not isinstance(detail, dict):
        print(f"Error fetching {det_id} ({code}): {detail}", file=sys.stderr)
        return 1
    verdict_detail = detail.get("verdict_detail") or {}
    comment_md = verdict_detail.get("draft_github_comment_md", "")
    head_sha = detail.get("head_sha") or ""
    if not yes:
        print("--- Proposed GitHub Comment ---")
        print(comment_md)
        ans = input("Post this comment to GitHub? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("Aborted.")
            return 1

    idem_key = f"cli-{det_id}-{uuid.uuid4().hex[:8]}"
    p_code, p_body = _api_request(
        base_url,
        token,
        "POST",
        f"/api/v1/detonations/{det_id}/approve",
        body={
            "action": "post_comment",
            "expected_head_sha": head_sha,
            "comment_markdown": comment_md,
        },
        headers={"Idempotency-Key": idem_key},
    )
    if p_code == 401:
        return 4
    if as_json:
        print(json.dumps(p_body, indent=2))
    else:
        print(f"Published ({p_code}): {p_body.get('comment_url', p_body)}")
    return 0 if p_code == 200 else 1


def _cmd_check(
    base_url: str,
    token: str,
    pr_url: str,
    allow_pypi_fallback: bool,
    as_json: bool,
    no_color: bool,
    timeout_s: int,
) -> int:
    color = _use_color(no_color)
    t_start = time.perf_counter()

    code, created = _api_request(
        base_url,
        token,
        "POST",
        "/api/v1/detonations",
        body={"target_url": pr_url, "allow_pypi_fallback": allow_pypi_fallback},
    )
    if code == 401:
        print("Unauthorized (401): verify DETONATE_TOKEN.", file=sys.stderr)
        return 4
    if code != 202 or not isinstance(created, dict):
        print(f"Failed to start detonation ({code}): {created}", file=sys.stderr)
        return 1

    det_id = created["id"]
    events_url = created["events_url"]
    if not as_json:
        print(_c(f"DETONATE  {pr_url}  (run: {det_id})", "1;36", color))

    def on_ev(ev: dict) -> None:
        if as_json:
            return
        elapsed = time.perf_counter() - t_start
        sev = ev.get("severity", "INFO")
        kind = ev.get("kind", "")
        summary = ev.get("summary", "")
        if sev in ("CRITICAL", "HIGH"):
            tag = _c(f"! {sev:<8}", "1;31", color)
        elif sev == "MEDIUM":
            tag = _c(f"! {sev:<8}", "1;33", color)
        else:
            tag = _c(f"  {ev.get('phase', 'info'):<8}", "36", color)
        print(f"  [{elapsed:4.1f}s] {tag} {kind}: {summary}", flush=True)

    try:
        _stream_sse(base_url, token, events_url, timeout_s, on_ev)
    except Exception as exc:
        if not as_json:
            print(f"  [warn] SSE interrupted ({exc}); fetching final state...", file=sys.stderr)

    f_code, detail = _api_request(base_url, token, "GET", f"/api/v1/detonations/{det_id}")
    if f_code != 200 or not isinstance(detail, dict):
        print(f"Failed to retrieve final detonation ({f_code}): {detail}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(detail, indent=2))
        return _exit_code_for_verdict(detail.get("verdict"))

    verdict = detail.get("verdict")
    risk_level = detail.get("risk_level")
    risk_score = detail.get("risk_score")
    verdict_detail = detail.get("verdict_detail") or {}
    timings = detail.get("timings_ms") or {}
    rewind = detail.get("rewind") or {}

    v_color = "1;32" if verdict == "NO_MALICIOUS_BEHAVIOR_OBSERVED" else ("1;33" if verdict == "SUSPICIOUS_BEHAVIOR_DETECTED" else "1;31")
    print()
    print(_c(f"Verdict:  {verdict}  risk={risk_score}/100 ({risk_level})", v_color, color))
    if rewind:
        print(f"Rewind:   {rewind.get('restore_ms')}ms -> {rewind.get('checkpoint_id')} (sentinel_verified={rewind.get('sentinel_verified')})")
    if timings:
        print(f"Total:    {timings.get('total_ms')}ms (llm={timings.get('llm_ms')}ms, rewind={timings.get('rewind_ms')}ms)")
    if verdict_detail.get("executive_summary"):
        print(f"Summary:  {verdict_detail['executive_summary']}")
    if verdict_detail.get("scope_disclaimer"):
        print(f"Scope:    {verdict_detail['scope_disclaimer']}")
    print(f"Inspect:  {base_url.rstrip('/')}/?run={det_id}")
    print(f"Publish:  python cli/detonate.py approve {det_id}")
    return _exit_code_for_verdict(verdict)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="detonate", description="Detonate zero-trust PR CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Detonate a GitHub PR URL")
    p_check.add_argument("pr_url", help="https://github.com/<owner>/<repo>/pull/<number>")
    p_check.add_argument("--allow-pypi-fallback", action="store_true")
    p_check.add_argument("--json", action="store_true")
    p_check.add_argument("--no-color", action="store_true")
    p_check.add_argument("--timeout", type=int, default=90)

    p_inbox = sub.add_parser("inbox", help="List open PRs from your GitHub Review Inbox")
    p_inbox.add_argument("--limit", type=int, default=10)
    p_inbox.add_argument("--json", action="store_true")

    p_approve = sub.add_parser("approve", help="Approve and post forensic comment to GitHub")
    p_approve.add_argument("detonation_id")
    p_approve.add_argument("--yes", action="store_true")
    p_approve.add_argument("--json", action="store_true")

    p_health = sub.add_parser("health", help="Check live 2-Sprite & Connector readiness")
    p_health.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    base_url = os.environ.get("DETONATE_URL", "").strip()
    token = os.environ.get("DETONATE_TOKEN", "").strip()
    if not base_url or not token:
        print("DETONATE_URL and DETONATE_TOKEN environment variables are required.", file=sys.stderr)
        return 4

    if args.cmd == "health":
        return _cmd_health(base_url, token, args.json)
    if args.cmd == "inbox":
        return _cmd_inbox(base_url, token, args.limit, args.json)
    if args.cmd == "approve":
        return _cmd_approve(base_url, token, args.detonation_id, args.yes, args.json)
    return _cmd_check(
        base_url, token, args.pr_url, args.allow_pypi_fallback, args.json, args.no_color, args.timeout
    )


if __name__ == "__main__":
    raise SystemExit(main())
