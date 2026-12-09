#!/usr/bin/env python3
"""SAST bằng Opengrep: gom rule (sast/rule-sources.txt + sast/rules/), quét các thư mục, xuất SARIF.

Lệnh:
  opengrep_scan.py rules            gom và kiểm tra rule vào $SAST_RULES_DIR
  opengrep_scan.py scan NAME PATH   quét PATH, ghi $SAST_OUT/NAME.{sarif,json,gl-sast.json}
  opengrep_scan.py sources I N      quét mã nguồn OpenStack (mục type = git trong kolla-build.conf),
                                    phần thứ I trên N (chia việc cho job song song); có KOLLA_IMAGES
                                    thì chỉ các mục có tên chứa một trong các tên đó

Biến môi trường:
  SAST_RULE_SOURCES   file khai báo nguồn rule ngoài (mặc định sast/rule-sources.txt)
  SAST_LOCAL_RULES    thư mục rule tự viết (mặc định sast/rules)
  SAST_RULES_DIR      nơi chứa rule đã gom (mặc định .cache/sast-rules)
  SAST_OUT            thư mục báo cáo (mặc định sast-reports)
  SAST_FAIL_SEVERITY  ngưỡng chặn: ERROR | WARNING | INFO, rỗng = chỉ báo cáo (quality gate)
  SAST_EXCLUDE        mẫu bỏ qua thêm, cách nhau bởi dấu cách (truyền vào --exclude)
  SAST_SOURCES_EXCLUDE  mẫu bỏ qua khi quét mã nguồn OpenStack (mặc định: tài liệu, test)
  OPENGREP_ARGS       tham số thêm cho opengrep scan
"""
import configparser
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

RULE_SOURCES = Path(os.environ.get("SAST_RULE_SOURCES", "sast/rule-sources.txt"))
LOCAL_RULES = Path(os.environ.get("SAST_LOCAL_RULES", "sast/rules"))
RULES_DIR = Path(os.environ.get("SAST_RULES_DIR", ".cache/sast-rules")).resolve()
OUT = Path(os.environ.get("SAST_OUT", "sast-reports")).resolve()
SEVERITY_ORDER = ["INFO", "WARNING", "ERROR"]
# Thư mục trong repo rule không chứa rule (test, ví dụ, CI của chính repo đó), và nhóm rule không phải bảo mật
# gây nhiễu (portability: quy ước đặt khóa i18n... cho ra hàng nghìn kết quả ở skyline-console)
SKIP_DIRS = {".git", ".github", ".gitlab", "test", "tests", "fixtures", "testdata", "examples", "stats", "portability"}
DEFAULT_EXCLUDES = ["node_modules", ".git", ".tox", "*.min.js", "**/static/*.bundle.*.js", ".cache",
                    # file test của chính rule (có chủ đích chứa mẫu lỗi)
                    "sast/rules"]
SOURCES_EXCLUDES = "doc api-ref releasenotes install-guide tests test functional *_test.py test_*.py"
# Không kiểm tra phiên bản mới qua mạng (mạng nội bộ)
BASE_ARGS = ["--disable-version-check"]


def run(cmd, **kw):
    print("+", " ".join(shlex.quote(str(c)) for c in cmd), flush=True)
    # Danh sách tham số, không qua shell
    return subprocess.run(cmd, **kw)  # nosemgrep: dangerous-subprocess-use-audit


def fetch(name, url, ref, dest):
    """Lấy đúng ref (SHA/tag/nhánh), độ sâu 1."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git = ["git", "-C", str(dest)]
    run(git + ["init", "-q"], check=True)
    run(git + ["remote", "add", "origin", url], check=True)
    if run(git + ["fetch", "-q", "--depth", "1", "origin", ref]).returncode != 0:
        raise SystemExit(f"[{name}] không lấy được {url} @ {ref} (proxy chặn? đổi URL sang mirror nội bộ)")
    run(git + ["checkout", "-q", "FETCH_HEAD"], check=True)


def is_rule_file(path):
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    return isinstance(data, dict) and isinstance(data.get("rules"), list) and all(
        isinstance(r, dict) and "id" in r for r in data["rules"])


def collect(src_root, subdirs, dest):
    n = 0
    src_root = src_root.resolve()
    for sub in subdirs:
        base = (src_root / sub).resolve()
        if not base.is_dir():
            print(f"  CẢNH BÁO: không có thư mục {sub}")
            continue
        for f in sorted(base.rglob("*")):
            rel = f.relative_to(src_root)
            if f.suffix not in (".yml", ".yaml") or f.name.endswith((".test.yml", ".test.yaml")):
                continue
            if SKIP_DIRS & set(rel.parts[:-1]) or not is_rule_file(f):
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, target)
            n += 1
    return n


def config_ok(config):
    """Rule hợp lệ: opengrep nạp được để quét một thư mục rỗng."""
    with tempfile.TemporaryDirectory() as empty:
        p = subprocess.run(["opengrep", "scan", *BASE_ARGS, "--quiet", "--json", "--config", str(config), empty],
                           capture_output=True, text=True)
    if p.returncode != 0:
        return False
    try:
        return not json.loads(p.stdout).get("errors")
    except ValueError:
        return False


def drop_invalid(source_dir):
    if config_ok(source_dir):
        return 0
    dropped = 0
    for f in sorted(source_dir.rglob("*.y*ml")):
        if not config_ok(f):
            print(f"  CẢNH BÁO: bỏ rule lỗi {f.relative_to(RULES_DIR)}")
            f.unlink()
            dropped += 1
    return dropped


def cmd_rules():
    if RULES_DIR.exists():
        shutil.rmtree(RULES_DIR)
    RULES_DIR.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        for line in RULE_SOURCES.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            name, url, ref, *subdirs = line.split()
            print(f"== [{name}] {url} @ {ref}: {' '.join(subdirs) or '.'}", flush=True)
            src = Path(tmp) / name
            fetch(name, url, ref, src)
            n = collect(src, subdirs or ["."], RULES_DIR / name)
            dropped = drop_invalid(RULES_DIR / name) if n else 0
            print(f"  {n - dropped} file rule")
    if LOCAL_RULES.is_dir():
        n = collect(LOCAL_RULES, ["."], RULES_DIR / "local")
        # Rule tự viết lỗi thì phải sửa, không lặng lẽ bỏ
        if n and not config_ok(RULES_DIR / "local"):
            raise SystemExit(f"Rule trong {LOCAL_RULES} không hợp lệ, chạy: opengrep scan --test {LOCAL_RULES}")
        print(f"== [local] {LOCAL_RULES}: {n} file rule")
    total = sum(1 for _ in RULES_DIR.rglob("*.y*ml"))
    if not total:
        raise SystemExit("Không có rule nào")
    print(f"Tổng: {total} file rule trong {RULES_DIR}")


def cmd_scan(name, target, cwd=None, extra_excludes=(), gitlab=True):
    OUT.mkdir(parents=True, exist_ok=True)
    sarif, js, gl = OUT / f"{name}.sarif", OUT / f"{name}.json", OUT / f"{name}.gl-sast.json"
    excludes = DEFAULT_EXCLUDES + list(extra_excludes) + os.environ.get("SAST_EXCLUDE", "").split()
    cmd = ["opengrep", "scan", *BASE_ARGS, "--config", str(RULES_DIR), "--quiet",
           f"--sarif-output={sarif}", f"--json-output={js}"]
    if gitlab:
        # Báo cáo SAST của GitLab (hiện ở MR/Security tab với bản có hỗ trợ)
        cmd.append(f"--gitlab-sast-output={gl}")
    for e in excludes:
        cmd += ["--exclude", e]
    cmd += shlex.split(os.environ.get("OPENGREP_ARGS", "")) + [str(target)]
    # Bảng kết quả dạng chữ của opengrep rất dài (log job GitLab giới hạn 4 MB): bỏ, in tóm tắt bên dưới
    p = run(cmd, stdout=subprocess.DEVNULL, cwd=cwd)
    if p.returncode not in (0, 1) or not js.exists():
        raise SystemExit(f"opengrep lỗi (exit {p.returncode})")
    # Ghi tên/phiên bản nguồn được quét vào SARIF để DevGuard/người đọc biết kết quả thuộc repo nào
    data = json.loads(sarif.read_text())
    for r in data.get("runs", []):
        r.setdefault("automationDetails", {})["id"] = f"opengrep/{name}"
        compact_rules(r)
    sarif.write_text(json.dumps(data))
    report = json.loads(js.read_text())
    for r in report.get("results", []):
        r["check_id"] = rule_id(r.get("check_id", ""))
    js.write_text(json.dumps(report))
    return summarize(name, report)


def rule_id(raw):
    """ID rule ổn định: opengrep đặt tiền tố theo đường dẫn thư mục rule (vd. "builds.x..cache.sast-rules."),
    đổi theo nơi chạy. Giữ phần từ tên nguồn rule trở đi, vd. "opengrep-rules.python.lang....".
    DevGuard so kết quả giữa các lần quét theo ID này."""
    marker = "sast-rules."
    i = raw.find(marker)
    return raw[i + len(marker):] if i >= 0 else raw


def compact_rules(run):
    """Chỉ giữ định nghĩa rule có kết quả (SARIF mặc định chứa cả ~750 rule, ~1,5 MB mỗi file)."""
    driver = run.get("tool", {}).get("driver", {})
    results = run.get("results", [])
    for res in results:
        res["ruleId"] = rule_id(res.get("ruleId", ""))
    used = {res["ruleId"] for res in results}
    kept = []
    for rule in driver.get("rules", []):
        rule["id"] = rule_id(rule.get("id", ""))
        if rule["id"] in used:
            kept.append(rule)
    driver["rules"] = kept
    index = {r["id"]: i for i, r in enumerate(kept)}
    for res in results:
        if "ruleIndex" in res:
            res["ruleIndex"] = index.get(res["ruleId"], -1)


def summarize(name, data):
    # Bỏ phát hiện đã đánh dấu "# nosemgrep: <rule>" trong mã (vẫn còn trong SARIF, kèm suppressions)
    results = [r for r in data.get("results", []) if not r.get("extra", {}).get("is_ignored")]
    ignored = len(data.get("results", [])) - len(results)
    counts = {s: 0 for s in SEVERITY_ORDER}
    for r in results:
        sev = r.get("extra", {}).get("severity", "INFO").upper()
        counts[sev if sev in counts else "INFO"] += 1
    print(f"\n[{name}] ERROR={counts['ERROR']} WARNING={counts['WARNING']} INFO={counts['INFO']}"
          f" (bỏ qua bằng nosemgrep: {ignored}, lỗi quét: {len(data.get('errors', []))})")
    # In tối đa 50 phát hiện nặng nhất, đầy đủ trong SARIF/JSON
    results.sort(key=lambda r: -SEVERITY_ORDER.index(r.get("extra", {}).get("severity", "INFO").upper()
                                                      if r.get("extra", {}).get("severity", "INFO").upper()
                                                      in SEVERITY_ORDER else 0))
    for r in results[:50]:
        e = r.get("extra", {})
        print(f"  {e.get('severity', '?'):7} {r['path']}:{r['start']['line']}  {r['check_id'].rsplit('.', 1)[-1]}")
    if len(results) > 50:
        print(f"  ... và {len(results) - 50} phát hiện khác (xem {OUT}/{name}.sarif)")
    return counts


def cmd_sources(shard, total):
    conf = configparser.ConfigParser(interpolation=None)
    conf.read("kolla-build.conf")
    wanted = os.environ.get("KOLLA_IMAGES", "").split()
    seen, sources = set(), []
    for sec in sorted(conf.sections()):
        s = conf[sec]
        if s.get("type") != "git" or (wanted and not any(w in sec for w in wanted)):
            continue
        key = (s["location"], s.get("reference", ""))
        if key not in seen:
            seen.add(key)
            sources.append((sec, *key))
    mine = sources[shard - 1::total]
    print(f"Phần {shard}/{total}: {len(mine)}/{len(sources)} nguồn: {' '.join(n for n, _, _ in mine) or '(không có)'}")
    excludes = os.environ.get("SAST_SOURCES_EXCLUDE", SOURCES_EXCLUDES).split()
    failed, totals = [], {s: 0 for s in SEVERITY_ORDER}
    with tempfile.TemporaryDirectory() as tmp:
        for name, url, ref in mine:
            print(f"\n=================== {name} ({url} @ {ref}) ===================", flush=True)
            dest = Path(tmp) / name
            branch = ["--branch", ref] if ref else []
            if run(["git", "clone", "-q", "--depth", "1", *branch, url, str(dest)]).returncode != 0:
                failed.append(name)
                continue
            try:
                # Quét trong thư mục nguồn để đường dẫn trong SARIF là tương đối (khớp repo gốc)
                counts = cmd_scan(f"source-{name}", ".", cwd=dest, extra_excludes=excludes, gitlab=False)
            except SystemExit as exc:
                print(exc)
                failed.append(name)
                continue
            for k in totals:
                totals[k] += counts[k]
            shutil.rmtree(dest, ignore_errors=True)
    print(f"\nTổng phần {shard}/{total}: ERROR={totals['ERROR']} WARNING={totals['WARNING']} INFO={totals['INFO']}")
    if failed:
        print(f"Lỗi clone/quét: {' '.join(failed)}")
    return totals, failed


def gate(counts):
    level = os.environ.get("SAST_FAIL_SEVERITY", "").upper()
    if not level:
        return 0
    if level not in SEVERITY_ORDER:
        raise SystemExit(f"SAST_FAIL_SEVERITY không hợp lệ: {level}")
    hit = sum(counts[s] for s in SEVERITY_ORDER[SEVERITY_ORDER.index(level):])
    if hit:
        print(f"\nQUALITY GATE: {hit} phát hiện mức >= {level}")
        return 1
    return 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "rules":
        cmd_rules()
    elif len(sys.argv) == 4 and sys.argv[1] == "scan":
        sys.exit(gate(cmd_scan(sys.argv[2], sys.argv[3])))
    elif len(sys.argv) == 4 and sys.argv[1] == "sources":
        totals, failed = cmd_sources(int(sys.argv[2]), int(sys.argv[3]))
        sys.exit(1 if failed else gate(totals))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
