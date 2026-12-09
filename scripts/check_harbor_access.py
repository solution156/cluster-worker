#!/usr/bin/env python3
"""Kiểm tra tài khoản Harbor trước khi push, và nói rõ lý do nếu không dùng được.

Gọi token endpoint của Harbor (chính là bước mà docker push thực hiện) rồi đọc quyền
thực sự được cấp trên project. Kết nối thẳng tới Harbor, không qua proxy.

Biến môi trường: HARBOR_REGISTRY, HARBOR_PROJECT, HARBOR_USER, HARBOR_PASSWORD,
                 HARBOR_SCHEME (mặc định https), HARBOR_TLS_VERIFY (mặc định true)
Thoát mã 1 nếu không có quyền push.
"""
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def need(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"Thiếu biến môi trường {name}")
    return value


registry = need("HARBOR_REGISTRY")
project = need("HARBOR_PROJECT")
user = need("HARBOR_USER")
password = need("HARBOR_PASSWORD")
scheme = os.environ.get("HARBOR_SCHEME", "https")

print(f"Harbor: {scheme}://{registry}  project: {project}")
print(f"Tài khoản: dài {len(user)} ký tự, có '$': {'$' in user}, có '+': {'+' in user}; "
      f"mật khẩu dài {len(password)} ký tự")
if user.startswith("robot") and "$" not in user:
    print("CẢNH BÁO: tên robot của Harbor thường có dạng robot$<project>+<tên>. Tên này thiếu '$', "
          "có thể GitLab đã coi '$<project>' là tham chiếu biến và xóa mất. Hãy tạo biến CI/CD "
          "với tùy chọn 'Expand variable reference' tắt.")

ctx = None
if os.environ.get("HARBOR_TLS_VERIFY", "true").lower() == "false":
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
)

query = urllib.parse.urlencode({
    "service": "harbor-registry",
    "scope": f"repository:{project}/ci-access-check:push,pull",
})
req = urllib.request.Request(f"{scheme}://{registry}/service/token?{query}")
req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())

try:
    with opener.open(req, timeout=30) as resp:
        body = json.loads(resp.read())
except urllib.error.HTTPError as err:
    if err.code == 401:
        sys.exit("401: Harbor từ chối tên đăng nhập hoặc mật khẩu. Kiểm tra HARBOR_USER/HARBOR_PASSWORD "
                 "(robot hết hạn, sai mật khẩu, hoặc ký tự '$' bị mất như cảnh báo ở trên).")
    sys.exit(f"Harbor trả HTTP {err.code} khi xin token: {err.read().decode(errors='replace')[:300]}")
except (urllib.error.URLError, OSError) as err:
    sys.exit(f"Không kết nối được Harbor tại {registry}: {err}")

token = body.get("token") or body.get("access_token")
if not token:
    sys.exit("Harbor không trả token")

segment = token.split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

granted = set()
for item in claims.get("access", []):
    if item.get("type") == "repository" and item.get("name", "").startswith(project + "/"):
        granted.update(item.get("actions", []))

print(f"Quyền được cấp trên project '{project}': {sorted(granted) or 'KHÔNG CÓ'}")
if "push" not in granted:
    sys.exit(f"Tài khoản đăng nhập được nhưng KHÔNG có quyền push vào project '{project}'. "
             f"Kiểm tra project có tồn tại không và cấp quyền Push cho tài khoản (robot: tab Robot Accounts).")
print("OK: có thể push.")