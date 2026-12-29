"""Reproducible latency, CoW rewind, and detection-accuracy benchmarks for DetonatePilot.

Runs real multi-iteration executions through the actual Stage 1 TriageEngine,
Stage 2 LocalSandboxBackend, Stage 3A PolicyGate, and Stage 3B ForensicSynthesizer,
then writes measured statistics to `benchmarks/results.json`.
"""

from __future__ import annotations

import asyncio
import json
import math
import platform
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control_plane.backends import LocalSandboxBackend  # noqa: E402
from control_plane.config import Settings  # noqa: E402
from control_plane.db import Database  # noqa: E402
from control_plane.orchestrator import ForensicOrchestrator  # noqa: E402
from control_plane.policy import PolicyGate  # noqa: E402
from tests.redteam_fixtures import ALL_FIXTURE_NAMES, load_redteam_fixture  # noqa: E402

RESULTS_PATH = Path(__file__).resolve().parent / "results.json"
ITERATIONS_PER_WORKLOAD = 5


def percentile(values: list[float], p: float) -> float:
    """Compute linear-interpolated percentile p (0-100) for a non-empty list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (p / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = rank - lo
    return round(ordered[lo] + frac * (ordered[hi] - ordered[lo]), 2)


def summarize_series(values: list[float]) -> dict[str, float]:
    """Return min, mean, p50, p95, max in milliseconds."""
    if not values:
        return {"min_ms": 0.0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    return {
        "min_ms": round(min(values), 2),
        "mean_ms": round(sum(values) / len(values), 2),
        "p50_ms": percentile(values, 50.0),
        "p95_ms": percentile(values, 95.0),
        "max_ms": round(max(values), 2),
    }


async def run_benchmarks(iterations: int = ITERATIONS_PER_WORKLOAD) -> dict[str, Any]:
    """Execute real multi-iteration benchmarks across all red-team and benign fixtures."""
    with tempfile.TemporaryDirectory(prefix="detonate-bench-") as tmpdir:
        db_path = Path(tmpdir) / "bench.db"
        settings = Settings(
            app_env="test",
            database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
            execution_backend="local",
            github_webhook_secret="bench-secret-0123456789abcdef",
            control_plane_api_token="bench-token-0123456789abcdef",
            llm_api_key="",
            command_timeout_s=30,
            total_timeout_s=60,
        )
        db = Database(db_path)
        await db.connect()
        backend = LocalSandboxBackend(default_command_timeout_s=30, default_total_timeout_s=60)
        orchestrator = ForensicOrchestrator(db=db, settings=settings, backend=backend)
        static_only_gate = PolicyGate()

        workloads: dict[str, Any] = {}
        try:
            for fixture_name in ALL_FIXTURE_NAMES:
                fx = load_redteam_fixture(fixture_name)
                expected_verdict = fx.metadata["expected_verdict"]

                # Evaluate static-only baseline (Stage 1 + PolicyGate with telemetry=None)
                static_triage = orchestrator.triage_engine.plan(fx.pr_context)
                static_only_triage_no_det = static_triage.model_copy(update={"detonation_required": False})
                static_only_decision = static_only_gate.evaluate(static_only_triage_no_det, None)

                triage_ms_list: list[float] = []
                detonation_ms_list: list[float] = []
                rewind_ms_list: list[float] = []
                total_ms_list: list[float] = []
                verdicts: list[str] = []
                policy_locks: list[bool] = []
                rewind_ok_count = 0

                for i in range(iterations):
                    fx_iter = load_redteam_fixture(
                        fixture_name,
                        head_sha_override=f"{fx.pr_context.head_sha[:32]}{i:08x}",
                    )
                    t0 = time.perf_counter()
                    detail = await orchestrator.execute_run(
                        pr=fx_iter.pr_context,
                        baseline_dir=fx_iter.baseline_dir,
                        patch_files=fx_iter.patch_files,
                    )
                    total_elapsed = (time.perf_counter() - t0) * 1000.0
                    total_ms_list.append(total_elapsed)

                    if detail.triage is not None:
                        triage_ms_list.append(float(detail.triage.triage_ms))
                    if detail.telemetry is not None:
                        detonation_ms_list.append(float(detail.telemetry.duration_ms))
                        rewind_ms_list.append(float(detail.telemetry.rewind_ms))
                        if detail.telemetry.rewind_verified:
                            rewind_ok_count += 1
                    verdicts.append(str(detail.verdict or "UNKNOWN"))
                    policy_locks.append(bool(detail.policy_locked))

                workloads[fixture_name] = {
                    "expected_verdict": expected_verdict,
                    "observed_verdicts": verdicts,
                    "final_verdict": verdicts[-1],
                    "policy_locked": all(policy_locks),
                    "detonation_required": static_triage.detonation_required,
                    "static_only_baseline_verdict": static_only_decision.status,
                    "rewind_verified_rate": (
                        round(rewind_ok_count / iterations, 3) if static_triage.detonation_required else None
                    ),
                    "triage_latency": summarize_series(triage_ms_list),
                    "detonation_latency": summarize_series(detonation_ms_list),
                    "rewind_latency": summarize_series(rewind_ms_list),
                    "total_pipeline_latency": summarize_series(total_ms_list),
                }
        finally:
            await db.close()

    # Compute detection accuracy & false-positive metrics
    attack_fixtures = ("supply_chain_exfil", "prompt_injection", "broken_ai_pr")
    benign_fixtures = ("benign_pr", "benign_code_pr")

    unified_caught = sum(1 for name in attack_fixtures if workloads[name]["final_verdict"] != "PASS")
    unified_exact_block = sum(
        1
        for name in ("supply_chain_exfil", "prompt_injection")
        if workloads[name]["final_verdict"] == "BLOCK" and workloads[name]["policy_locked"]
    )
    static_only_caught = sum(
        1 for name in attack_fixtures if workloads[name]["static_only_baseline_verdict"] != "PASS"
    )
    static_only_exact_block = sum(
        1
        for name in ("supply_chain_exfil", "prompt_injection")
        if workloads[name]["static_only_baseline_verdict"] == "BLOCK"
    )
    false_positives = sum(1 for name in benign_fixtures if workloads[name]["final_verdict"] != "PASS")

    results: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "backend": "local_subprocess",
            "iterations_per_workload": iterations,
        },
        "summary": {
            "static_only_triage_p50_ms": workloads["benign_pr"]["total_pipeline_latency"]["p50_ms"],
            "static_only_triage_p95_ms": workloads["benign_pr"]["total_pipeline_latency"]["p95_ms"],
            "full_detonation_benign_p50_ms": workloads["benign_code_pr"]["total_pipeline_latency"]["p50_ms"],
            "full_detonation_benign_p95_ms": workloads["benign_code_pr"]["total_pipeline_latency"]["p95_ms"],
            "cow_rewind_p50_ms": workloads["benign_code_pr"]["rewind_latency"]["p50_ms"],
            "cow_rewind_p95_ms": workloads["benign_code_pr"]["rewind_latency"]["p95_ms"],
            "unified_detection_rate": round(unified_caught / len(attack_fixtures), 3),
            "unified_immutable_block_rate_on_attacks": round(unified_exact_block / 2.0, 3),
            "static_only_detection_rate": round(static_only_caught / len(attack_fixtures), 3),
            "static_only_block_rate_on_attacks": round(static_only_exact_block / 2.0, 3),
            "false_positive_rate": round(false_positives / len(benign_fixtures), 3),
        },
        "workloads": workloads,
    }
    return results


def print_summary_table(results: dict[str, Any]) -> None:
    """Print a clean ASCII summary table of benchmark results."""
    print("\n=== DetonatePilot Benchmark Results ===")
    header = (
        f"{'Workload':<20} {'Static-Only':<12} {'Unified':<10} {'Locked':<8} "
        f"{'Total P50':>10} {'Total P95':>10} {'Rewind P50':>11}"
    )
    print(header)
    print("-" * len(header))
    for name, data in results["workloads"].items():
        p50 = f"{data['total_pipeline_latency']['p50_ms']:.1f} ms"
        p95 = f"{data['total_pipeline_latency']['p95_ms']:.1f} ms"
        rw = (
            f"{data['rewind_latency']['p50_ms']:.2f} ms"
            if data["detonation_required"]
            else "skipped"
        )
        print(
            f"{name:<20} {data['static_only_baseline_verdict']:<12} {data['final_verdict']:<10} "
            f"{str(data['policy_locked']):<8} {p50:>10} {p95:>10} {rw:>11}"
        )
    s = results["summary"]
    print("\n--- Accuracy & Latency Summary ---")
    print(
        f"Static-only docs PR latency : P50={s['static_only_triage_p50_ms']:.1f} ms, "
        f"P95={s['static_only_triage_p95_ms']:.1f} ms"
    )
    print(
        f"Full detonation code PR     : P50={s['full_detonation_benign_p50_ms']:.1f} ms, "
        f"P95={s['full_detonation_benign_p95_ms']:.1f} ms "
        f"(Rewind P50={s['cow_rewind_p50_ms']:.2f} ms, P95={s['cow_rewind_p95_ms']:.2f} ms)"
    )
    print(
        f"Detection rate (red-team)   : Unified={s['unified_detection_rate'] * 100:.1f}% "
        f"(Immutable BLOCK on attacks={s['unified_immutable_block_rate_on_attacks'] * 100:.1f}%) "
        f"vs Static-Only={s['static_only_detection_rate'] * 100:.1f}% "
        f"(BLOCK={s['static_only_block_rate_on_attacks'] * 100:.1f}%)"
    )
    print(f"False-positive rate (benign): {s['false_positive_rate'] * 100:.1f}%\n")


def main() -> None:
    results = asyncio.run(run_benchmarks())
    RESULTS_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print_summary_table(results)
    print(f"Wrote benchmark results to {RESULTS_PATH}")


if __name__ == "__main__":
    main()
