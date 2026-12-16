#!/usr/bin/env python3
"""Check which services Compose selects and guard against host-network sysctls."""

import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
ENV = dict(
    os.environ,
    APP_SECRET="0" * 64,
    COMPOSE_PROFILES="",
    HPG_NODE_TOKEN="",
    HPG_WG_PRIVATE_KEY="",
    INSTALL_TOKEN="",
)

for filename in ("deploy/docker-compose.yml", "deploy/docker-compose.lite.yml"):
    compose = [
        "docker", "compose", "--project-name", "hpg-compose-check",
        "--env-file", ".env.example", "-f", filename,
    ]
    for profile, target, expected in (
        (None, None, False),
        ("node", None, False),
        ("node", "wireguard", True),
        ("mesh", None, True),
    ):
        profile_args = ["--profile", profile] if profile else []
        target_args = [target] if target else []
        config = subprocess.check_output(
            [*compose, *profile_args, "config", "--format", "json", *target_args],
            cwd=ROOT, env=ENV, text=True,
        )
        service = json.loads(config)["services"].get("wireguard")
        scenario = f"{filename} (profile={profile}, target={target})"
        if (service is not None) != expected:
            state = "enabled" if expected else "disabled"
            raise SystemExit(f"{scenario}: expected wireguard to be {state}")
        if service is None:
            continue
        if service.get("network_mode") != "host":
            raise SystemExit(f"{scenario}: wireguard must use the host network")
        if any(key.startswith(("net.", "net/")) for key in service.get("sysctls", {})):
            raise SystemExit(f"{scenario}: Docker rejects network sysctls with host networking")

print("WireGuard Compose profile and host networking checks passed for both stacks.")
