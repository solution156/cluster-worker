#!/usr/bin/env python3
"""Gom bằng chứng của một lần build vào thư mục phát hành (job release:evidence).

Chỉ dùng thư viện chuẩn. Đầu vào là artifact của các job trước, đầu ra trong $RELEASE_DIR:
  images.txt                    image đã promote kèm digest (promote:harbor)
  sbom/<image>.cdx.json         SBOM CycloneDX từng image (release:sbom)
  reports/trivy/                báo cáo Trivy lúc quét (JSON; bảng: trivy convert --format table)
  reports/patch/                báo cáo vá
  reports/sast/                 kết quả Opengrep (SARIF 2.1.0)
  vex/vex.openvex.json          các tuyên bố VEX trong vex/*.openvex.json gộp lại (OpenVEX)
  vex/vex.cdx.json              cùng nội dung dạng CycloneDX VEX (DevGuard nhận định dạng này)
  provenance/slsa-provenance.json  predicate SLSA Provenance v1 (release:sign đính vào từng image)
  SUMMARY.md                    tóm tắt lỗ hổng/SAST theo image và nguồn
  devguard/<image>/             predicate JSON gửi lên DevGuard (devguard:upload, devguard-scanner attest):
                                image.json (dòng images.txt), patch.json (báo cáo vá); báo cáo Trivy gửi
                                thẳng reports/trivy/trivy-<image>.json

Biến môi trường: RELEASE_DIR (mặc định release), VEX_DIR (mặc định vex), FINAL_TAG và biến CI của GitLab;
phiên bản lấy từ file VERSION. Có build-info.json (docker_build.py) thì base image của
từng Dockerfile được ghi vào Provenance.

Không chép bảng Trivy (trivy-*.txt) và JSON Opengrep: trùng nội dung với JSON Trivy và SARIF, mà artifact của job
có giới hạn dung lượng. Hai loại đó vẫn có trong artifact của job quét.
"""
import datetime
import glob
import json
import os
import shutil

OUT = os.environ.get("RELEASE_DIR", "release")
VEX_DIR = os.environ.get("VEX_DIR", "vex")
NOW = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def env(name, default=""):
    return os.environ.get(name, default)


# Tag chính thức (workflow của .gitlab-ci.yml tính từ nhánh/tag và commit)
TAG = env("FINAL_TAG")
VERSION = open("VERSION", encoding="utf-8").read().strip() if os.path.isfile("VERSION") else ""


def copy(pattern, dest):
    os.makedirs(dest, exist_ok=True)
    files = sorted(glob.glob(pattern))
    for f in files:
        shutil.copy2(f, dest)
    return files


def image_name(path, prefix, suffix):
    base = os.path.basename(path)
    return base[len(prefix):-len(suffix)]


# --------------------------------------------------------------------------- VEX
# OpenVEX justification -> CycloneDX analysis.justification
JUSTIFICATION = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
# OpenVEX status -> CycloneDX analysis.state
STATE = {
    "not_affected": "not_affected",
    "affected": "exploitable",
    "fixed": "resolved",
    "under_investigation": "in_triage",
}


def merge_vex():
    statements, authors = [], set()
    for path in sorted(glob.glob(os.path.join(VEX_DIR, "*.openvex.json"))):
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        if not doc.get("@context", "").startswith("https://openvex.dev/ns"):
            raise SystemExit(f"{path}: không phải tài liệu OpenVEX (@context)")
        authors.add(doc.get("author", ""))
        for st in doc.get("statements", []):
            if "vulnerability" not in st or "status" not in st or not st.get("products"):
                raise SystemExit(f"{path}: statement thiếu vulnerability/status/products: {st}")
            if st["status"] == "not_affected" and not (st.get("justification") or st.get("impact_statement")):
                raise SystemExit(f"{path}: not_affected phải có justification hoặc impact_statement: {st}")
            statements.append(st)
    if not statements:
        return 0
    os.makedirs(os.path.join(OUT, "vex"), exist_ok=True)
    openvex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"{env('CI_PROJECT_URL')}/vex/{env('CI_PIPELINE_ID')}",
        "author": ", ".join(sorted(a for a in authors if a)) or env("CI_PROJECT_PATH"),
        "timestamp": NOW,
        "version": 1,
        "statements": statements,
    }
    with open(os.path.join(OUT, "vex", "vex.openvex.json"), "w", encoding="utf-8") as f:
        json.dump(openvex, f, indent=2)

    vulns = []
    for st in statements:
        v = st["vulnerability"]
        vid = v.get("name") or v.get("@id")
        refs = []
        for p in st["products"]:
            subs = [s["@id"] for s in p.get("subcomponents", []) if "@id" in s]
            refs += subs or [p["@id"]]
        analysis = {"state": STATE.get(st["status"], "in_triage")}
        if st.get("justification") in JUSTIFICATION:
            analysis["justification"] = JUSTIFICATION[st["justification"]]
        detail = st.get("impact_statement") or st.get("status_notes") or st.get("action_statement")
        if detail:
            analysis["detail"] = detail
        vulns.append({"id": vid, "analysis": analysis, "affects": [{"ref": r} for r in refs]})
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"timestamp": NOW},
        "vulnerabilities": vulns,
    }
    with open(os.path.join(OUT, "vex", "vex.cdx.json"), "w", encoding="utf-8") as f:
        json.dump(cdx, f, indent=2)
    return len(statements)


# --------------------------------------------------------------------------- SLSA
def provenance():
    """Predicate SLSA Provenance v1. Subject (image + digest) do cosign attest tự điền khi đính vào image."""
    # Mã nguồn và pipeline nằm cùng repo
    deps = [{
        "uri": f"git+{env('CI_PROJECT_URL')}@{env('CI_COMMIT_REF_NAME')}",
        "digest": {"gitCommit": env("CI_COMMIT_SHA")},
    }]
    # Base image (FROM) của từng Dockerfile, do docker_build.py ghi
    if os.path.isfile("build-info.json"):
        with open("build-info.json", encoding="utf-8") as f:
            for item in json.load(f):
                for base in item.get("baseImages", []):
                    deps.append({"uri": f"docker://{base}", "name": f"{item['image']}:base-image"})
    pred = {
        "buildDefinition": {
            "buildType": f"{env('CI_PROJECT_URL')}/-/blob/{env('CI_COMMIT_SHA')}/.gitlab-ci.yml",
            "externalParameters": {
                "repository": env("CI_PROJECT_URL"),
                "ref": env("CI_COMMIT_REF_NAME"),
                "version": VERSION,
                "imageTag": TAG,
            },
            "internalParameters": {
                "pipelineSource": env("CI_PIPELINE_SOURCE"),
                "patchSeverity": env("TRIVY_PATCH_SEVERITY"),
                "gateSeverity": env("TRIVY_GATE_SEVERITY"),
            },
            "resolvedDependencies": deps,
        },
        "runDetails": {
            "builder": {"id": f"{env('CI_SERVER_URL')}/{env('CI_PROJECT_PATH')}/-/runners"},
            "metadata": {
                "invocationId": env("CI_PIPELINE_URL"),
                "startedOn": env("CI_PIPELINE_CREATED_AT") or NOW,
                "finishedOn": NOW,
            },
        },
    }
    os.makedirs(os.path.join(OUT, "provenance"), exist_ok=True)
    with open(os.path.join(OUT, "provenance", "slsa-provenance.json"), "w", encoding="utf-8") as f:
        json.dump(pred, f, indent=2)


# --------------------------------------------------------------------------- tóm tắt
def trivy_counts(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    c = {"CRITICAL": 0, "HIGH": 0, "fixable": 0}
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = v.get("Severity")
            if sev in c:
                c[sev] += 1
                if v.get("FixedVersion"):
                    c["fixable"] += 1
    return c


def sast_counts(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    c = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for r in data.get("results", []):
        if r.get("extra", {}).get("is_ignored"):
            continue
        sev = r.get("extra", {}).get("severity", "INFO").upper()
        c[sev if sev in c else "INFO"] += 1
    return c


def summary(trivy_files, patch_files, sast_files, vex_count):
    images = []
    if os.path.isfile(os.path.join(OUT, "images.txt")):
        with open(os.path.join(OUT, "images.txt"), encoding="utf-8") as f:
            images = [line.strip() for line in f if line.strip()]
    lines = [
        f"# Bằng chứng build {TAG}",
        "",
        f"Pipeline: {env('CI_PIPELINE_URL')}  ",
        f"Commit: `{env('CI_COMMIT_SHA')}` ({env('CI_COMMIT_REF_NAME')})  ",
        f"Image đã promote: {len(images)}  ",
        f"Tuyên bố VEX: {vex_count}  ",
        f"Báo cáo vá: {', '.join(os.path.basename(p) for p in patch_files) or 'không có'} (reports/patch/)",
        "",
        "## Lỗ hổng lúc quét (trước khi vá)",
        "",
        "Số lỗ hổng CRITICAL/HIGH do Trivy tìm thấy ngay sau build; `có bản vá` là số đã có phiên bản sửa "
        "(patch:* tự nâng cấp). Kết quả sau vá: verify:trivy chặn mọi CRITICAL có bản vá còn sót.",
        "",
        "| Image | CRITICAL | HIGH | có bản vá |",
        "|---|---:|---:|---:|",
    ]
    for path in trivy_files:
        name = image_name(path, "trivy-", ".json")
        c = trivy_counts(path)
        lines.append(f"| {name} | {c['CRITICAL']} | {c['HIGH']} | {c['fixable']} |")
    lines += ["", "## SAST (Opengrep)", "", "| Mã nguồn | ERROR | WARNING | INFO |", "|---|---:|---:|---:|"]
    for path in sast_files:
        name = image_name(path, "", ".json")
        c = sast_counts(path)
        lines.append(f"| {name} | {c['ERROR']} | {c['WARNING']} | {c['INFO']} |")
    with open(os.path.join(OUT, "SUMMARY.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


# --------------------------------------------------------------------------- DevGuard
def devguard_predicates(patch_files):
    """DevGuard chỉ nhận attestation là object JSON: bọc dòng images.txt và báo cáo vá (Markdown)."""
    path = os.path.join(OUT, "images.txt")
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    reports = {image_name(p, "patch-report-", ".md"): p for p in patch_files}
    for line in lines:
        ref, digest = line.split("@", 1)
        repo, tag = ref.rsplit(":", 1)
        name = repo.rsplit("/", 1)[-1]
        d = os.path.join(OUT, "devguard", name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "image.json"), "w", encoding="utf-8") as f:
            json.dump({
                "image": repo, "tag": tag, "digest": digest, "reference": line,
                "pipeline": env("CI_PIPELINE_URL"), "commit": env("CI_COMMIT_SHA"),
                "ref": env("CI_COMMIT_REF_NAME"), "promotedAt": NOW,
            }, f, indent=2)
        # patch:images ghi patch-report-<image>.md; patch:selected ghi chung patch-report-selected.md
        report = reports.get(name) or reports.get("selected")
        if report:
            with open(report, encoding="utf-8") as f:
                text = f.read()
            with open(os.path.join(d, "patch.json"), "w", encoding="utf-8") as f:
                json.dump({"image": name, "source": os.path.basename(report), "format": "markdown",
                           "report": text}, f, indent=2)


def main():
    os.makedirs(OUT, exist_ok=True)
    trivy = copy("trivy-*.json", os.path.join(OUT, "reports", "trivy"))
    patch = copy("patch-report-*.md", os.path.join(OUT, "reports", "patch"))
    copy("sast-reports/*.sarif", os.path.join(OUT, "reports", "sast"))
    # JSON Opengrep chỉ dùng để đếm cho SUMMARY.md, không chép
    sast = sorted(s for s in glob.glob("sast-reports/*.json") if not s.endswith(".gl-sast.json"))
    vex_count = merge_vex()
    provenance()
    summary(trivy, patch, sast, vex_count)
    devguard_predicates(patch)


if __name__ == "__main__":
    main()
