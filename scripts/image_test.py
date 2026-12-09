#!/usr/bin/env python3
"""Kiểm thử image vừa build (job test:image).

Chạy container từ tag tạm trên daemon dùng chung (DOCKER_HOST), dùng Docker SDK. Mỗi image trong
built-images.txt được kiểm tra theo các biến dưới đây (đặt cái nào thì kiểm tra cái đó):

  TEST_CMD        lệnh chạy trong container mới (sh -c), phải thoát mã 0. Ví dụ "myapp --version"
  TEST_PORT       cổng container lắng nghe. Container chạy nền, một container thăm dò (PROBE_IMAGE) dùng
  TEST_HTTP_PATH  chung network namespace gọi http://127.0.0.1:<cổng>/<TEST_HTTP_PATH> tới khi trả 2xx/3xx
                  (không đặt TEST_HTTP_PATH thì chỉ kiểm tra mở được kết nối TCP). Không cần publish cổng
                  nên chạy được cả khi daemon là dind/máy khác mà job không gọi tới cổng của nó được
  (image có HEALTHCHECK)  chờ trạng thái healthy

Không đặt TEST_CMD/TEST_PORT và image không có HEALTHCHECK: chỉ cảnh báo, không chặn. Muốn kiểm thử
riêng (gọi API, chạy test suite...) thì sửa job test:image trong .gitlab-ci.yml.

Biến khác:
  HARBOR_REGISTRY, HARBOR_PROJECT, BUILD_TAG   image cần kiểm tra: <registry>/<project>/<tên>:<BUILD_TAG>
  TEST_ENV        biến môi trường cho container, dạng "KEY=VALUE KEY2=VALUE2"
  TEST_TIMEOUT    số giây chờ tối đa (mặc định 120)
  PROBE_IMAGE     image chạy container thăm dò, cần python3 (mặc định PYTHON_IMAGE của pipeline)
  TEST_HOST       đặt thì publish cổng và gọi thẳng http://<TEST_HOST>:<cổng publish> từ job, không dùng
                  container thăm dò (khi job gọi tới được cổng trên máy chạy daemon)
  TEST_IMAGES     chỉ kiểm tra các image này (cách nhau bởi dấu cách); mặc định mọi image trong built-images.txt
  TEST_PULL       "false" kiểm trực tiếp image đã build local; mặc định kéo image từ registry.
  TEST_HEALTHCHECK  "false": không chạy container chờ HEALTHCHECK (image cần dịch vụ khác mới healthy)
  TEST_DIRECT_REQUIRED  "true" buộc kiểm entrypoint trực tiếp, không dùng shell.
  TEST_DIRECT_ENTRYPOINT, TEST_DIRECT_USER, TEST_DIRECT_EXIT, TEST_DIRECT_MESSAGE
                    yêu cầu đường dẫn entrypoint, uid:gid khác 0, mã lỗi và thông báo chính xác cần thấy;
                    container chạy network-disabled, read-only và dùng TEST_ENV.
Log container được ghi ra test-logs/<tên>.log (artifact).
"""
import os
import socket
import sys
import time
import urllib.error
import urllib.request

import docker


def env(name, default=""):
    return os.environ.get(name, default)


REGISTRY, PROJECT, TAG = env("HARBOR_REGISTRY"), env("HARBOR_PROJECT"), env("BUILD_TAG")
TIMEOUT = int(env("TEST_TIMEOUT", "120"))
# Có TEST_HOST: gọi cổng publish từ job. Không có: thăm dò từ container dùng chung mạng với container kiểm thử
TEST_HOST = env("TEST_HOST")
PROBE_IMAGE = env("PROBE_IMAGE") or env("PYTHON_IMAGE")
# Chạy trong container thăm dò: argv = cổng, đường dẫn (rỗng = chỉ thử TCP). In kết quả, thoát 0 nếu sẵn sàng
PROBE_SCRIPT = """
import socket, sys, urllib.request, urllib.error
port, path = sys.argv[1], sys.argv[2]
try:
    if path:
        url = "http://127.0.0.1:%s/%s" % (port, path.lstrip("/"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(url, timeout=5) as r:
                print("%s -> HTTP %s" % (url, r.status)); sys.exit(0 if r.status < 400 else 1)
        except urllib.error.HTTPError as e:
            print("%s -> HTTP %s" % (url, e.code)); sys.exit(1)
    socket.create_connection(("127.0.0.1", int(port)), timeout=5).close()
    print("TCP 127.0.0.1:%s mở" % port)
except OSError as e:
    print("127.0.0.1:%s -> %s" % (port, e)); sys.exit(1)
"""
CONTAINER_ENV = dict(item.split("=", 1) for item in env("TEST_ENV").split() if "=" in item)
# Gọi thẳng máy chủ docker, không qua proxy
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def save_logs(name, container):
    os.makedirs("test-logs", exist_ok=True)
    try:
        logs = container.logs(stdout=True, stderr=True).decode(errors="replace")
    except docker.errors.DockerException as exc:
        logs = f"(không đọc được log: {exc})"
    with open(f"test-logs/{name}.log", "w", encoding="utf-8") as f:
        f.write(logs)
    return logs


def tail(text, n=40):
    return "\n".join(text.rstrip().splitlines()[-n:])


def run_cmd(client, name, ref):
    cmd = env("TEST_CMD")
    print(f"-- TEST_CMD: {cmd}", flush=True)
    c = client.containers.create(ref, entrypoint=["sh", "-c"], command=[cmd], environment=CONTAINER_ENV)
    try:
        c.start()
        code = c.wait(timeout=TIMEOUT)["StatusCode"]
        logs = save_logs(f"{name}-cmd", c)
        print(tail(logs))
        if code != 0:
            return f"TEST_CMD thoát mã {code}"
        print("OK: TEST_CMD thoát mã 0")
        return None
    except Exception as exc:  # hết giờ (requests timeout) hoặc lỗi daemon
        save_logs(f"{name}-cmd", c)
        return f"TEST_CMD lỗi: {exc}"
    finally:
        c.remove(force=True)


def run_direct(client, name, ref):
    """Check image identity and run its unmodified entrypoint without a shell."""
    import re
    entry = env("TEST_DIRECT_ENTRYPOINT")
    user = env("TEST_DIRECT_USER")
    expected_status = env("TEST_DIRECT_EXIT")
    message = env("TEST_DIRECT_MESSAGE")
    if not entry.startswith("/") or not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", user):
        return "TEST_DIRECT requires an absolute entrypoint and non-root numeric uid:gid"
    if not re.fullmatch(r"[1-9][0-9]*", expected_status) or not message:
        return "TEST_DIRECT requires a nonzero exit code and an expected diagnostic"
    try:
        config = client.images.get(ref).attrs.get("Config") or {}
        if config.get("Entrypoint") != [entry] or config.get("Cmd") not in (None, []):
            return "unexpected image entrypoint or default command"
        if config.get("User") != user:
            return "unexpected image user"
        # Do not override entrypoint, command or UID. No external network is needed.
        c = client.containers.create(ref, environment=CONTAINER_ENV, network_disabled=True, read_only=True)
    except Exception as exc:
        return f"cannot create direct smoke container: {type(exc).__name__}"
    try:
        c.start()
        status = c.wait(timeout=TIMEOUT)["StatusCode"]
        c.reload()
        state = c.attrs.get("State") or {}
        logs = save_logs(f"{name}-direct", c)
        if state.get("Error") or state.get("OOMKilled"):
            return "container runtime error or OOM"
        if status != int(expected_status) or message not in logs:
            return f"unexpected direct smoke result: exit={status}, expected diagnostic absent or exit mismatched"
        print("OK: direct entrypoint reached expected missing-config error")
        return None
    except Exception as exc:
        return f"direct smoke failed to start or complete: {type(exc).__name__}"
    finally:
        c.remove(force=True)


def probe_ready(client, c, port, path):
    """Thăm dò từ container dùng chung network namespace với c, không cần publish cổng."""
    probe = client.containers.create(PROBE_IMAGE, entrypoint=["python3", "-c", PROBE_SCRIPT],
                                     command=[port, path], network_mode=f"container:{c.id}")
    try:
        probe.start()
        code = probe.wait(timeout=30)["StatusCode"]
        out = probe.logs().decode(errors="replace").strip().splitlines()
        return code == 0, (out[-1] if out else f"container thăm dò thoát mã {code}")
    finally:
        probe.remove(force=True)


def service_ready(c, host_port, path):
    if path:
        url = f"http://{TEST_HOST}:{host_port}/{path.lstrip('/')}"
        try:
            with OPENER.open(url, timeout=5) as resp:
                return resp.status < 400, f"{url} -> HTTP {resp.status}"
        except urllib.error.HTTPError as err:
            return False, f"{url} -> HTTP {err.code}"
        except OSError as exc:
            return False, f"{url} -> {exc}"
    try:
        with socket.create_connection((TEST_HOST, int(host_port)), timeout=5):
            return True, f"TCP {TEST_HOST}:{host_port} mở"
    except OSError as exc:
        return False, f"TCP {TEST_HOST}:{host_port}: {exc}"


def run_service(client, name, ref, healthcheck):
    port = env("TEST_PORT")
    path = env("TEST_HTTP_PATH")
    ports = {f"{port}/tcp": None} if port and TEST_HOST else {}
    print(f"-- chạy nền{' cổng ' + port if port else ''}{' healthcheck' if healthcheck else ''}", flush=True)
    c = client.containers.run(ref, detach=True, ports=ports, environment=CONTAINER_ENV)
    try:
        deadline, last = time.time() + TIMEOUT, ""
        host_port = None
        while time.time() < deadline:
            c.reload()
            state = c.attrs["State"]
            if state["Status"] in ("exited", "dead"):
                logs = save_logs(name, c)
                return f"container dừng (mã {state.get('ExitCode')}):\n{tail(logs)}"
            ok = True
            if healthcheck:
                health = state.get("Health", {}).get("Status")
                last = f"healthcheck: {health}"
                if health == "unhealthy":
                    save_logs(name, c)
                    return "healthcheck báo unhealthy"
                ok = health == "healthy"
            if ok and port and not TEST_HOST:
                ok, last = probe_ready(client, c, port, path)
            elif ok and port:
                binding = (c.attrs["NetworkSettings"]["Ports"] or {}).get(f"{port}/tcp") or []
                host_port = host_port or (binding[0]["HostPort"] if binding else None)
                ok, last = service_ready(c, host_port, path) if host_port else (False, "chưa có cổng publish")
            if ok:
                save_logs(name, c)
                print(f"OK: {last}")
                return None
            # Khoảng nghỉ giữa các lần thăm dò, vòng lặp đã giới hạn bởi TEST_TIMEOUT
            time.sleep(3)  # nosemgrep: arbitrary-sleep
        logs = save_logs(name, c)
        return f"hết {TIMEOUT}s chưa sẵn sàng ({last}):\n{tail(logs)}"
    finally:
        c.remove(force=True)


def main():
    names = env("TEST_IMAGES").split() or open("built-images.txt", encoding="utf-8").read().split()
    client = docker.from_env(timeout=TIMEOUT + 60)
    pull = env("TEST_PULL", "true").lower()
    if pull not in ("true", "false"):
        sys.exit("TEST_PULL must be true or false")
    if env("TEST_PORT") and not TEST_HOST:
        if not PROBE_IMAGE:
            sys.exit("Thiếu PROBE_IMAGE/PYTHON_IMAGE cho container thăm dò (hoặc đặt TEST_HOST)")
        client.images.pull(PROBE_IMAGE)
    failed, skipped = [], []
    for name in names:
        ref = f"{REGISTRY}/{PROJECT}/{name}:{TAG}"
        print(f"\n==================== {ref} ====================", flush=True)
        if pull == "true":
            client.images.pull(ref)
        healthcheck = bool((client.images.get(ref).attrs.get("Config") or {}).get("Healthcheck", {}).get("Test"))
        # Image cần dịch vụ khác mới healthy (controller cần Postgres/Redis, frontend cần host controller)
        if env("TEST_HEALTHCHECK", "true").lower() == "false":
            healthcheck = False
        did = False
        if env('TEST_DIRECT_REQUIRED').lower() == 'true' or any(env(key) for key in ('TEST_DIRECT_ENTRYPOINT', 'TEST_DIRECT_USER', 'TEST_DIRECT_EXIT', 'TEST_DIRECT_MESSAGE')):
            did = True
            err = run_direct(client, name, ref)
            if err:
                failed.append(f"{name}: {err}")
                print("LỖI:", err)
                continue
        if env("TEST_CMD"):
            did = True
            err = run_cmd(client, name, ref)
            if err:
                failed.append(f"{name}: {err}")
                print("LỖI:", err)
                continue
        if env("TEST_PORT") or healthcheck:
            did = True
            err = run_service(client, name, ref, healthcheck)
            if err:
                failed.append(f"{name}: {err}")
                print("LỖI:", err)
        if not did:
            skipped.append(name)
            print("CẢNH BÁO: không có TEST_CMD, TEST_PORT hay HEALTHCHECK, image không được kiểm thử")
    if skipped:
        print("\nChưa kiểm thử:", " ".join(skipped))
    if failed:
        sys.exit("\nKiểm thử lỗi:\n" + "\n".join(failed))
    print("\nKiểm thử xong.")


if __name__ == "__main__":
    main()
