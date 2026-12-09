#!/usr/bin/env python3
"""Promote image trong Harbor: gắn tag chính thức vào các artifact đã qua kiểm thử.

Chỉ dùng thư viện chuẩn. Promote theo inventory và digest đã kiểm, đọc lại tag.
Không copy layer hoặc xóa candidate; retention là việc quản trị registry.

Biến môi trường:
  HARBOR_REGISTRY      host Harbor, ví dụ push-registry.example.invalid (có thể kèm cổng)
  HARBOR_SCHEME        chỉ https
  HARBOR_TLS_VERIFY    chỉ true; registry CA phải được tin cậy
  HARBOR_PROJECT       project Harbor, ví dụ replace-me-project
  HARBOR_USER / HARBOR_PASSWORD   robot account có quyền push/tag/xóa tag trong project
  CANDIDATE_TAG        tag tạm do job build đẩy lên
  FINAL_TAG            tag chính thức cần gắn
  BUILT_IMAGES_FILE    inventory của lần build (phải chỉ có cluster-worker)
  VERIFIED_DIGESTS_FILE digest cuối từ bước verify đáng tin; thiếu file thì fail
  IMAGES_FILE          file ghi danh sách image đã promote, mỗi dòng "<registry>/<project>/<repo>:<tag>@<digest>"
                       (mặc định images.txt; stage release dùng để tạo SBOM và ký)
"""
import base64
import json
import os
import re

import sys
import urllib.error
import urllib.parse
import urllib.request


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit(f"Thiếu biến môi trường {name}")
    return value


REGISTRY = env("HARBOR_REGISTRY", required=True)
SCHEME = env("HARBOR_SCHEME", "https")
PROJECT = env("HARBOR_PROJECT", required=True)
USER = env("HARBOR_USER", required=True)
PASSWORD = env("HARBOR_PASSWORD", required=True)
CANDIDATE = env("CANDIDATE_TAG", required=True)
FINAL = env("FINAL_TAG", required=True)

if SCHEME != "https" or env("HARBOR_TLS_VERIFY", "true").lower() != "true":
    sys.exit("Harbor promotion requires HTTPS and TLS verification")
if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", FINAL):
    sys.exit("Harbor promotion requires a versioned release tag")
if not re.fullmatch(re.escape(FINAL) + r"-p[1-9][0-9]*", CANDIDATE):
    sys.exit("Candidate tag must belong to the same release and pipeline")

BASE = f"{SCHEME}://{REGISTRY}/api/v2.0"

ctx = None

# ProxyHandler({}) = không dùng proxy từ biến môi trường
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ctx),
)
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Authorization", AUTH)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with opener.open(req, timeout=60) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")


def enc(value):
    # Harbor yêu cầu encode 2 lần với tên repository có dấu "/"
    return urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="")


def list_repositories():
    page = 1
    while True:
        status, data = call(
            "GET",
            f"/projects/{urllib.parse.quote(PROJECT)}/repositories?page={page}&page_size=100",
        )
        if status != 200:
            sys.exit(f"Không liệt kê được repository (HTTP {status}): {data}")
        if not data:
            return
        for repo in data:
            # name dạng "<project>/<repo>"
            yield repo["name"].split("/", 1)[1]
        if len(data) < 100:
            return
        page += 1


def artifact_digest(repo, ref):
    status, data = call(
        "GET",
        f"/projects/{urllib.parse.quote(PROJECT)}/repositories/{enc(repo)}/artifacts/{urllib.parse.quote(ref)}",
    )
    if status == 200:
        return data["digest"]
    if status == 404:
        return None
    sys.exit(f"Lỗi đọc artifact {repo}:{ref} (HTTP {status}): {data}")


def main():
    promoted = skipped = 0

    # This component has exactly one permitted build. Do not discover other
    # repositories by tag: unrelated projects may use the same tag.
    try:
        with open(env("BUILT_IMAGES_FILE", "built-images.txt"), encoding="utf-8") as f:
            names = f.read().split()
        with open(env("VERIFIED_DIGESTS_FILE", "release/verified-image-digests.json"), encoding="utf-8") as f:
            expected = json.load(f)
    except (OSError, ValueError) as exc:
        sys.exit(f"Thiếu inventory hoặc verified digest: {type(exc).__name__}")
    if names != ["cluster-worker"] or not isinstance(expected, dict) or set(expected) != set(names):
        sys.exit("Inventory không đúng worker được phép")
    if not all(isinstance(d, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in expected.values()):
        sys.exit("Verified digest không hợp lệ")

    # Bước 1: lập kế hoạch và kiểm tra conflict trước khi đổi bất kỳ tag nào,
    # để không bao giờ promote dở dang một nửa bộ image.
    plan = []
    for repo in names:
        cand_digest = artifact_digest(repo, CANDIDATE)
        if cand_digest != expected[repo]:
            sys.exit(f"{repo}: candidate khác digest đã kiểm")
        final_digest = artifact_digest(repo, FINAL)
        if final_digest not in (None, cand_digest):
            sys.exit(f"{repo}:{FINAL} đã tồn tại với digest khác và không được ghi đè. Chưa đổi tag nào.")
        plan.append((repo, cand_digest, final_digest))

    # Bước 2: thực hiện
    for repo, cand_digest, final_digest in plan:
        base = f"/projects/{urllib.parse.quote(PROJECT)}/repositories/{enc(repo)}/artifacts"
        if final_digest == cand_digest:
            print(f"= {repo}: {FINAL} đã trỏ tới đúng digest, bỏ qua")
            skipped += 1
        else:
            status, data = call("POST", f"{base}/{cand_digest}/tags", {"name": FINAL})
            if status not in (200, 201):
                sys.exit(f"Không gắn được tag {repo}:{FINAL} (HTTP {status}): {data}")
            print(f"+ {repo}: {CANDIDATE} -> {FINAL} ({cand_digest[:19]})")
            promoted += 1

        if artifact_digest(repo, FINAL) != cand_digest:
            sys.exit(f"Read-back thất bại hoặc digest thay đổi: {repo}:{FINAL}")

    if promoted + skipped == 0:
        sys.exit(f"Không tìm thấy image nào mang tag {CANDIDATE} trong project {PROJECT}")
    with open(env("IMAGES_FILE", "images.txt"), "w") as f:
        for repo, cand_digest, _ in sorted(plan):
            f.write(f"{REGISTRY}/{PROJECT}/{repo}:{FINAL}@{cand_digest}\n")
    print(f"Xong: {promoted} image được promote, {skipped} bỏ qua")


if __name__ == "__main__":
    main()