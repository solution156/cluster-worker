#!/usr/bin/env python3
"""Workspace build adapter. The original docker_build.py is not modified.

Dockerfiles using RUN --mount need BuildKit. Use Docker CLI + Buildx only for
those files, then hand the loaded image back to the original SDK push logic.
All other Dockerfiles use the original Engine API build path.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import docker
import docker_build as original

PLATFORM = "linux/amd64"
MOUNT_RE = re.compile(r"(?im)^\s*RUN\s+--mount(?:=|\s)")


def needs_buildkit(dockerfile):
    return bool(MOUNT_RE.search(Path(dockerfile).read_text(encoding="utf-8")))


class WorkspaceBuildAPI:
    def __init__(self, client):
        self.client = client
        self.cli_env = os.environ.copy()
        # Match the SDK's daemon; do not inherit an unrelated buildx context.
        self.cli_env.pop("DOCKER_CONTEXT", None)
        self.cli_env.pop("BUILDX_BUILDER", None)
        self.cli_env.pop("DOCKER_CONFIG", None)  # .ci-harbor-login writes ~/.docker/config.json
        self.cli = ["docker"]
        if os.environ.get("DOCKER_HOST"):
            self.cli += ["--host", os.environ["DOCKER_HOST"]]

    def preflight(self, rows):
        if not any(needs_buildkit(df) for _, df, _ in rows):
            return
        if not shutil.which("docker"):
            raise SystemExit("BuildKit required: configure BUILD_PYTHON_IMAGE with Python, Docker CLI and Buildx from the internal registry.")
        try:
            subprocess.run(self.cli + ["buildx", "version"], env=self.cli_env, check=True)
            subprocess.run(self.cli + ["buildx", "inspect", "default", "--bootstrap"], env=self.cli_env, check=True)
        except subprocess.CalledProcessError as exc:
            raise SystemExit("Buildx or the default Docker builder is unavailable; check BUILD_PYTHON_IMAGE and DOCKER_HOST.") from exc

    def build(self, *, path, dockerfile, tag, buildargs, labels, rm, forcerm,
              pull, nocache, target, decode):
        df = Path(path) / dockerfile
        if not needs_buildkit(df):
            yield from self.client.api.build(
                path=path, dockerfile=dockerfile, tag=tag, buildargs=buildargs,
                labels=labels, rm=rm, forcerm=forcerm, pull=pull,
                nocache=nocache, target=target, decode=decode, platform=PLATFORM,
            )
            return
        cmd = self.cli + ["buildx", "build", "--builder", "default", "--load",
                          "--platform", PLATFORM, "--progress", "plain",
                          "--provenance=false", "--file", str(df), "--tag", tag]
        if pull:
            cmd.append("--pull")
        if nocache:
            cmd.append("--no-cache")
        if target:
            cmd.extend(["--target", target])
        # Do not print the argument list; proxy values can include credentials.
        for key, value in buildargs.items():
            cmd.extend(["--build-arg", f"{key}={value}"])
        for key, value in labels.items():
            cmd.extend(["--label", f"{key}={value}"])
        cmd.append(path)
        print(f"Builder=BuildKit platform={PLATFORM}", flush=True)
        try:
            subprocess.run(cmd, env=self.cli_env, check=True)
            image_id = self.client.images.get(tag).id
        except (subprocess.CalledProcessError, docker.errors.DockerException) as exc:
            # Avoid printing CalledProcessError.cmd (may contain proxy credentials).
            yield {"error": f"BuildKit build/load failed for {tag}: {type(exc).__name__}"}
            return
        # The original build function consumes aux.ID and pushes the candidate.
        yield {"aux": {"ID": image_id}}


def main():
    rows = original.read_list(original.env("IMAGES_LIST", "images.list"))
    args = original.parse_build_args()
    client = docker.from_env(timeout=1800)
    info = client.info()
    if info.get("OSType") != "linux" or info.get("Architecture") not in ("x86_64", "amd64"):
        raise SystemExit("Workspace images require a Linux/amd64 Docker daemon (upstream artifacts are amd64).")
    api = WorkspaceBuildAPI(client)
    api.preflight(rows)
    adapter = SimpleNamespace(api=api, images=client.images)
    results = [original.build(adapter, *row, args) for row in rows]
    Path("built-images.txt").write_text("".join(row["image"] + "\n" for row in results), encoding="utf-8")
    Path("build-info.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\nDa build:", " ".join(row["image"] for row in results), "(da push)" if original.PUSH else "(khong push)")


if __name__ == "__main__":
    main()
