#!/usr/bin/env python3
"""Build image từ các Dockerfile trong repo (job build:image / build:smoke).

Dùng Docker SDK nói chuyện với daemon dùng chung (DOCKER_HOST): không cần docker CLI.
Danh sách image lấy từ IMAGES_LIST (mỗi dòng "<tên> <Dockerfile> <thư mục context>", lấy từ ci/images.txt).

Biến môi trường:
  HARBOR_REGISTRY, HARBOR_PROJECT   nơi push image: <registry>/<project>/<tên>:<BUILD_TAG>
  BUILD_TAG          tag tạm (pipeline FULL) hoặc tag thử (MR, nhánh công việc)
  PUSH               "true": push lên Harbor; khác: chỉ build (kiểm tra Dockerfile build được)
  IMAGES_LIST        file danh sách image (mặc định images.list)
  BUILD_ARGS         --build-arg thêm, dạng "KEY=VALUE KEY2=VALUE2"
  DOCKER_TARGET      stage cần build trong Dockerfile nhiều stage (để trống = stage cuối)
  DOCKER_PULL        "true" (mặc định): luôn kéo lại base image để có bản vá mới nhất
  DOCKER_NO_CACHE    "true": build lại toàn bộ, không dùng cache layer của daemon
  FINAL_TAG          ghi vào nhãn org.opencontainers.image.version
  HTTP_PROXY/HTTPS_PROXY/NO_PROXY (và chữ thường)   chuyển vào docker build (apt, pip, npm... trong Dockerfile)

Đầu ra:
  built-images.txt   tên các image đã build, mỗi dòng một tên (scan/patch/verify dùng)
  build-info.json    image, Dockerfile, context, base image (FROM), digest; release:evidence đưa vào Provenance
"""
import datetime
import json
import os
import re
import sys

import docker


def env(name, default=""):
    return os.environ.get(name, default)


def need(name):
    value = env(name)
    if not value:
        sys.exit(f"Thiếu biến môi trường {name}")
    return value


REGISTRY = need("HARBOR_REGISTRY")
PROJECT = need("HARBOR_PROJECT")
TAG = need("BUILD_TAG")
PUSH = env("PUSH").lower() == "true"
NOW = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
# Không cho "/": tên image còn dùng làm tên file báo cáo (trivy-<tên>.json, sbom/<tên>.cdx.json)
NAME_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")


def read_list(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) > 3:
                sys.exit(f"{path}:{n}: cần \"<tên> [Dockerfile] [context]\", nhận: {line}")
            name = parts[0]
            dockerfile = parts[1] if len(parts) > 1 else "Dockerfile"
            context = parts[2] if len(parts) > 2 else "."
            if not NAME_RE.match(name):
                sys.exit(f"{path}:{n}: tên image không hợp lệ: {name} (chữ thường, số, . _ -)")
            if not os.path.isdir(context):
                sys.exit(f"{path}:{n}: không có thư mục context {context}")
            if not os.path.isfile(dockerfile):
                sys.exit(f"{path}:{n}: không có Dockerfile {dockerfile}")
            rows.append((name, dockerfile, context))
    if not rows:
        sys.exit(f"{path} không có image nào")
    return rows


def base_images(dockerfile, build_args):
    """Các image trong FROM (bỏ stage nội bộ và scratch), thay ${ARG} bằng giá trị mặc định/--build-arg."""
    args, stages, bases = {}, set(), []
    text = open(dockerfile, encoding="utf-8").read()
    text = re.sub(r"\\\n", " ", text)
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"(?i)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(\S*))?", line)
        if m and not bases:  # ARG trước FROM đầu tiên mới dùng được trong FROM
            args[m.group(1)] = build_args.get(m.group(1), (m.group(2) or "").strip("\"'"))
            continue
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line)
        if not m:
            continue
        image = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda v: args.get(v.group(1), v.group(0)), m.group(1))
        if image.lower() not in stages and image != "scratch":
            bases.append(image)
        if m.group(2):
            stages.add(m.group(2).lower())
    return bases


def parse_build_args():
    out = {k: env(k) for k in PROXY_KEYS if env(k)}
    for item in env("BUILD_ARGS").split():
        if "=" not in item:
            sys.exit(f"BUILD_ARGS: \"{item}\" thiếu dấu =, cần dạng KEY=VALUE")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def build(client, name, dockerfile, context, build_args):
    ref = f"{REGISTRY}/{PROJECT}/{name}:{TAG}"
    labels = {
        "org.opencontainers.image.title": name,
        "org.opencontainers.image.source": env("CI_PROJECT_URL"),
        "org.opencontainers.image.revision": env("CI_COMMIT_SHA"),
        "org.opencontainers.image.created": NOW,
        "org.opencontainers.image.version": env("FINAL_TAG", TAG),
        "org.opencontainers.image.ref.name": env("CI_COMMIT_REF_NAME"),
        "ci.pipeline": env("CI_PIPELINE_URL"),
    }
    # Dockerfile tương đối với context (yêu cầu của API build); nằm ngoài context thì SDK tự gói kèm
    df = os.path.relpath(os.path.abspath(dockerfile), os.path.abspath(context))
    print(f"\n==================== build {ref} ====================", flush=True)
    print(f"Dockerfile={dockerfile} context={context}", flush=True)
    image_id, error = None, None
    for chunk in client.api.build(
        path=context, dockerfile=df, tag=ref, buildargs=build_args, labels=labels, rm=True, forcerm=True,
        pull=env("DOCKER_PULL", "true").lower() == "true", nocache=env("DOCKER_NO_CACHE").lower() == "true",
        target=env("DOCKER_TARGET") or None, decode=True,
    ):
        if "stream" in chunk:
            sys.stdout.write(chunk["stream"])
            sys.stdout.flush()
        if "aux" in chunk and "ID" in chunk["aux"]:
            image_id = chunk["aux"]["ID"]
        if "error" in chunk:
            error = chunk["error"]
    if error or not image_id:
        sys.exit(f"Build {name} lỗi: {error or 'không nhận được image ID'}")

    digest = ""
    if PUSH:
        print(f"Push  {ref}", flush=True)
        for msg in client.images.push(f"{REGISTRY}/{PROJECT}/{name}", tag=TAG, stream=True, decode=True):
            if "error" in msg:
                sys.exit(f"Push {name} thất bại: {msg['error']}")
            status = msg.get("status", "")
            if "digest:" in status:
                digest = status.split("digest:", 1)[1].split()[0]
                print(f"OK    {ref}@{digest}", flush=True)
    return {
        "image": name, "reference": ref, "digest": digest, "imageId": image_id,
        "dockerfile": dockerfile, "context": context, "baseImages": base_images(dockerfile, build_args),
        "target": env("DOCKER_TARGET"), "pushed": PUSH,
    }


def main():
    rows = read_list(env("IMAGES_LIST", "images.list"))
    build_args = parse_build_args()
    client = docker.from_env(timeout=1800)
    info = [build(client, *row, build_args) for row in rows]
    with open("built-images.txt", "w", encoding="utf-8") as f:
        f.write("".join(i["image"] + "\n" for i in info))
    with open("build-info.json", "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)
    print("\nĐã build:", " ".join(i["image"] for i in info), "(đã push)" if PUSH else "(không push)")


if __name__ == "__main__":
    main()
