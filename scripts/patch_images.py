#!/usr/bin/env python3
"""Vá image theo báo cáo Trivy: thêm MỘT lớp nâng cấp gói lên image tag tạm.

Đọc trivy-<image>.json (do job scan:trivy tạo). Với mỗi image có lỗ hổng mức
TRIVY_PATCH_SEVERITY đã có bản vá:
  - gói OS Debian/Ubuntu: apt-get install --only-upgrade <gói>
  - gói OS Alpine: apk add --upgrade <gói>
  - gói Python trong virtualenv (lang-pkgs, python-pkg): pip install <gói>>=<bản vá nhỏ nhất>
rồi build lớp mới "FROM <image>:<tag tạm>", push đè lên CHÍNH tag tạm đó. Job verify:trivy
quét lại, test:image kiểm thử, promote gắn tag chính thức cho bản đã vá.

Lỗ hổng không vá được bằng cách thêm lớp (thư viện Go/Rust đã biên dịch vào binary ứng dụng;
gói npm đã đóng gói vào giao diện) chỉ được liệt kê: phải nâng phiên bản trong go.mod, Cargo.lock,
package-lock.json (hoặc bản Go/Rust dùng để build). verify:trivy sẽ chặn nếu còn mức chặn.

Đầu ra (đổi tên qua biến PATCH_REPORT / RESCAN_FILE, mỗi image một file):
  patch-report.md     tóm tắt đã vá gì, còn lại gì
  rescan-images.txt   image cần verify:trivy quét lại (mọi image có lỗ hổng mức chặn)

Biến môi trường:
  HARBOR_REGISTRY, HARBOR_PROJECT, BUILD_TAG
  SCAN_IMAGES            danh sách image, cách nhau bởi dấu cách
  TRIVY_PATCH_SEVERITY   mức cần vá, ví dụ "CRITICAL" hoặc "CRITICAL,HIGH"
  TRIVY_GATE_SEVERITY    mức chặn promote (để biết image nào cần quét lại)
  PATCH_APT_PURGE        gói apt/apk GỠ khỏi image khi dính lỗ hổng mức vá (kể cả chưa có bản vá), cách nhau
                         bởi dấu cách; mặc định trống
  PATCH_PIP_HOLD         gói pip KHÔNG tự nâng (cách nhau bởi dấu cách); mặc định trống
  HTTP_PROXY/HTTPS_PROXY/NO_PROXY (và chữ thường)  chuyển vào docker build cho apt/apk/pip
"""
import json
import os
import re
import sys
import tempfile

import docker
from packaging.version import InvalidVersion, Version


def need(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"Thiếu biến môi trường {name}")
    return value


def canon(name):
    """Tên gói pip chuẩn hóa: PyJWT, pyjwt, py_jwt là một."""
    return re.sub(r"[-_.]+", "-", name).lower()


def severities(name, default):
    return {s.strip().upper() for s in os.environ.get(name, default).split(",") if s.strip()}


REGISTRY = need("HARBOR_REGISTRY")
PROJECT = need("HARBOR_PROJECT")
TAG = need("BUILD_TAG")
IMAGES = need("SCAN_IMAGES").split()
PATCH_SEV = severities("TRIVY_PATCH_SEVERITY", "CRITICAL")
GATE_SEV = severities("TRIVY_GATE_SEVERITY", "CRITICAL")
PURGE = set(os.environ.get("PATCH_APT_PURGE", "").split())
PIP_HOLD = {canon(n) for n in os.environ.get("PATCH_PIP_HOLD", "").split()}
APT_TYPES = ("ubuntu", "debian")
APK_TYPES = ("alpine",)
PROXY_ARGS = {
    k: os.environ[k]
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
    if os.environ.get(k)
}


def pick_python_fix(installed, fixed):
    """Bản vá nhỏ nhất lớn hơn bản đang cài. FixedVersion của Trivy có thể là "2.2.2, 1.26.19"."""
    try:
        current = Version(installed)
    except InvalidVersion:
        return None
    candidates = []
    for part in fixed.split(","):
        try:
            v = Version(part.strip().lstrip(">=v "))
        except InvalidVersion:
            continue
        if v > current:
            candidates.append(v)
    return str(min(candidates)) if candidates else None


def venv_root(pkg_path):
    """opt/app/venv/lib/python3.12/site-packages/x.dist-info/METADATA -> /opt/app/venv"""
    if "/lib/python" not in pkg_path:
        return None
    root = "/" + pkg_path.split("/lib/python", 1)[0].strip("/")
    # Python của hệ điều hành do trình quản lý gói OS quản lý, không pip đè lên được
    if root in ("/usr", "/usr/local", "/"):
        return None
    return root


class Plan:
    def __init__(self):
        self.pkg_manager = ""          # apt | apk (theo hệ điều hành của image)
        self.upgrade = set()           # gói OS cần nâng
        self.purge = set()             # gói OS cần gỡ
        self.pip = {}                  # {venv: {gói: bản}}
        self.skipped = []              # lỗ hổng không vá tự động được
        self.gate_hit = False          # còn lỗ hổng mức chặn có bản vá

    def empty(self):
        return not self.upgrade and not self.purge and not self.pip


def plan(report):
    p = Plan()
    for result in report.get("Results") or []:
        cls, typ = result.get("Class"), result.get("Type")
        if cls == "os-pkgs":
            p.pkg_manager = "apt" if typ in APT_TYPES else "apk" if typ in APK_TYPES else ""
        for vuln in result.get("Vulnerabilities") or []:
            sev = vuln.get("Severity", "").upper()
            fixed = vuln.get("FixedVersion")
            if cls == "os-pkgs" and p.pkg_manager and vuln["PkgName"] in PURGE and sev in PATCH_SEV:
                p.purge.add(vuln["PkgName"])
                continue
            # Báo cáo có cả lỗ hổng chưa có bản vá (để nhìn đủ như Harbor); không vá, không tính vào ngưỡng
            if not fixed:
                continue
            if sev in GATE_SEV:
                p.gate_hit = True
            if sev not in PATCH_SEV:
                continue
            name, installed = vuln["PkgName"], vuln.get("InstalledVersion", "")
            desc = f"{vuln['VulnerabilityID']} {name} {installed} -> {fixed}"
            if cls == "os-pkgs" and p.pkg_manager:
                p.upgrade.add(name)
            elif cls == "lang-pkgs" and typ == "python-pkg" and canon(name) in PIP_HOLD:
                p.skipped.append(f"{desc} (giữ nguyên theo PATCH_PIP_HOLD)")
            elif cls == "lang-pkgs" and typ == "python-pkg":
                root = venv_root(vuln.get("PkgPath") or result.get("Target", ""))
                version = pick_python_fix(installed, fixed)
                if root and version:
                    current = p.pip.setdefault(root, {}).get(name)
                    if not current or Version(version) > Version(current):
                        p.pip[root][name] = version
                else:
                    p.skipped.append(f"{desc} ({vuln.get('PkgPath') or result.get('Target')})")
            else:
                # gobinary, rustbinary, node-pkg...: phải sửa ở mã nguồn rồi build lại
                p.skipped.append(f"{desc} ({typ}: {result.get('Target')})")
    return p


FAIL_MARK = "PATCH-FAIL:"


def pip_spec(name, version):
    """Từ bản vá nhỏ nhất tới trước major kế tiếp: pip được chọn bản tương thích với các gói khác
    thay vì ghim cứng ==, nhưng không nhảy major."""
    return f"{name}>={version},<{Version(version).major + 1}"


def dockerfile(base, user, p):
    lines = [f"FROM {base}", "USER root"]
    if p.pkg_manager == "apt":
        if p.purge:
            # Gỡ trước khi nâng: gói bị gỡ có trong danh sách nâng thì --only-upgrade tự bỏ qua
            lines.append(
                "RUN DEBIAN_FRONTEND=noninteractive apt-get purge -y " + " ".join(sorted(p.purge))
                + " && apt-get clean && rm -rf /var/lib/apt/lists/*"
            )
        if p.upgrade:
            lines.append(
                "RUN apt-get update"
                " && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade --no-install-recommends "
                + " ".join(sorted(p.upgrade))
                + " && apt-get clean && rm -rf /var/lib/apt/lists/*"
            )
    elif p.pkg_manager == "apk":
        if p.purge:
            lines.append("RUN apk del --no-cache " + " ".join(sorted(p.purge)))
        upgrade = sorted(p.upgrade - p.purge)
        if upgrade:
            # --upgrade chỉ nâng gói đã cài lên bản mới nhất trong kho của bản Alpine đó
            lines.append("RUN apk add --no-cache --upgrade " + " ".join(upgrade))
    # Regex khớp dòng "tên==bản" của pip freeze cho các gói giữ nguyên
    hold_re = "|".join(sorted(n.replace("-", "[-_.]") for n in PIP_HOLD)) or "^$"
    for root, pkgs in sorted(p.pip.items()):
        specs = " ".join(f"'{pip_spec(n, v)}'" for n, v in sorted(pkgs.items()))
        # Cài cả nhóm một lượt (để pip giải phụ thuộc chung); lỗi thì cài từng gói, gói nào không
        # cài được thì in PATCH-FAIL rồi bỏ qua (verify:trivy sẽ chặn nếu còn lỗ hổng mức chặn).
        lines.append(
            f"RUN export PIP_CONSTRAINT=/tmp/patch-hold.txt;"
            f" {root}/bin/pip freeze | grep -iE '^({hold_re})==' > $PIP_CONSTRAINT || true;"
            f" P='{root}/bin/pip install --no-cache-dir'; $P {specs}"
            f" || for s in {specs}; do $P \"$s\" || echo \"{FAIL_MARK} $s\"; done;"
            f" {root}/bin/pip check || echo 'CẢNH BÁO: pip check báo xung đột phụ thuộc';"
            f" rm -f $PIP_CONSTRAINT"
        )
    lines.append(f"LABEL ci.patch.pipeline=\"{os.environ.get('CI_PIPELINE_ID', '')}\"")
    if user:
        lines.append(f"USER {user}")
    return "\n".join(lines) + "\n"


def build_and_push(client, repo, text):
    """Trả về các gói pip không vá được (dòng PATCH-FAIL trong log build)."""
    pip_failed, tail = [], []
    with tempfile.TemporaryDirectory() as ctx:
        with open(os.path.join(ctx, "Dockerfile"), "w") as f:
            f.write(text)
        for chunk in client.api.build(path=ctx, tag=f"{repo}:{TAG}", rm=True, forcerm=True,
                                      pull=False, buildargs=PROXY_ARGS, decode=True):
            if "error" in chunk:
                # Kèm mấy dòng log cuối để báo cáo thấy được lỗi thật, không chỉ "non-zero code"
                raise RuntimeError(chunk["error"].strip() + "\n" + "\n".join(tail))
            for line in chunk.get("stream", "").splitlines():
                if not line.strip():
                    continue
                print("   ", line, flush=True)
                tail = (tail + [line])[-15:]
                if line.startswith(FAIL_MARK):
                    pip_failed.append(line[len(FAIL_MARK):].strip())
    for msg in client.images.push(repo, tag=TAG, stream=True, decode=True):
        if "error" in msg:
            raise RuntimeError(f"push: {msg['error']}")
    return pip_failed


def main():
    client = docker.from_env(timeout=1800)
    report_lines = [f"# Vá image theo Trivy (tag {TAG}, mức vá {','.join(sorted(PATCH_SEV))})", ""]
    rescan, failed = [], []

    for image in IMAGES:
        path = f"trivy-{image}.json"
        if not os.path.isfile(path):
            sys.exit(f"Thiếu báo cáo {path} (job scan:trivy chưa quét image {image}?)")
        with open(path) as f:
            p = plan(json.load(f))
        if p.gate_hit:
            rescan.append(image)
        if p.empty():
            report_lines.append(f"- **{image}**: không có gì để vá"
                                + (f", {len(p.skipped)} lỗ hổng không vá tự động được" if p.skipped else ""))
            report_lines += [f"  - bỏ qua: {s}" for s in p.skipped]
            continue

        repo = f"{REGISTRY}/{PROJECT}/{image}"
        print(f"=================== {image} ===================", flush=True)
        try:
            base = client.images.pull(repo, tag=TAG)
            text = dockerfile(f"{repo}:{TAG}", base.attrs["Config"].get("User") or "", p)
            print(text, flush=True)
            pip_failed = build_and_push(client, repo, text)
        except (RuntimeError, docker.errors.DockerException) as exc:
            print(f"LỖI vá {image}: {exc}", file=sys.stderr)
            failed.append(image)
            report_lines.append(f"- **{image}**: VÁ THẤT BẠI:\n  ```\n  " + str(exc).replace("\n", "\n  ") + "\n  ```")
            continue
        report_lines.append(f"- **{image}**: đã vá")
        if p.purge:
            report_lines.append(f"  - {p.pkg_manager} gỡ: {' '.join(sorted(p.purge))}")
        if p.upgrade:
            report_lines.append(f"  - {p.pkg_manager} nâng: {' '.join(sorted(p.upgrade - p.purge))}")
        for root, pkgs in sorted(p.pip.items()):
            report_lines.append(f"  - pip ({root}): " + " ".join(pip_spec(n, v) for n, v in sorted(pkgs.items())))
        report_lines += [f"  - pip KHÔNG vá được: {s}" for s in pip_failed]
        report_lines += [f"  - bỏ qua: {s}" for s in p.skipped]

    with open(os.environ.get("PATCH_REPORT", "patch-report.md"), "w") as f:
        f.write("\n".join(report_lines) + "\n")
    with open(os.environ.get("RESCAN_FILE", "rescan-images.txt"), "w") as f:
        f.write(" ".join(rescan) + "\n")
    print("\n".join(report_lines))
    print(f"\nImage cần quét lại: {' '.join(rescan) or '(không có)'}")
    if failed:
        sys.exit(f"Vá thất bại: {' '.join(failed)}")


if __name__ == "__main__":
    main()
