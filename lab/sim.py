"""内存模拟层：数据库 / 假 shell / 虚拟文件系统 / 虚拟网络 / 模板引擎 / XML 解析 / JWT

全部为仿真实现。本模块不含 subprocess、socket、os.system 等真实执行能力。
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import posixpath
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlparse

# ------------------------------------------------------------------ 数据库

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.row_factory = None
_LOCK = threading.Lock()


def _init_db():
    cur = _DB.cursor()
    cur.executescript(
        """
        CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, pwd TEXT, role TEXT);
        CREATE TABLE products(id INTEGER PRIMARY KEY, title TEXT, price REAL);
        CREATE TABLE orders(id INTEGER PRIMARY KEY, owner TEXT, no TEXT,
                            status TEXT, amount REAL, note TEXT);
        CREATE TABLE secrets(name TEXT PRIMARY KEY, value TEXT);
        INSERT INTO users VALUES (1,'admin','Adm1n#2026','admin');
        INSERT INTO users VALUES (2,'lin.xiaoyu','Sunny@2026','member');
        INSERT INTO users VALUES (3,'guest','guest','guest');
        INSERT INTO products VALUES (1001,'青禾保温杯',129.0);
        INSERT INTO products VALUES (1002,'洛川手账本',39.0);
        INSERT INTO products VALUES (1003,'拾光帆布包',69.0);
        INSERT INTO orders VALUES (5001,'lin.xiaoyu','INV-1001','未支付',129.0,'普通会员订单');
        INSERT INTO orders VALUES (5002,'admin','INV-9001','已发货',0.0,'管理员测试订单 SECRET_PLACEHOLDER');
        """
    )
    _DB.commit()


_init_db()


def put_secret(name: str, value: str):
    with _LOCK:
        _DB.execute("INSERT OR REPLACE INTO secrets VALUES (?,?)", (name, value))
        _DB.commit()


def sql(query: str):
    """执行查询；出错时把数据库原始错误抛出去（这也是注入的可观察信号）。"""
    with _LOCK:
        cur = _DB.cursor()
        cur.execute(query)
        rows = cur.fetchall()
        _DB.commit()
        return rows


# ------------------------------------------------------------------ 虚拟文件系统

FS: dict[str, str] = {
    "/var/www/html/index.php": "<?php echo '青禾商城'; ?>",
    "/var/www/html/about.php": "青禾商城 · 关于我们：一家只卖三件商品的小店。",
    "/var/www/html/promo.php": "促销页：满 100 减 10。",
    "/var/www/html/detail.php": "商品详情页模板。",
    "/var/www/html/logs/access.log": "127.0.0.1 - - [28/Nov/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200\n",
    "/var/www/html/out.txt": "",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    "/flag.txt": "FLAG{fs-placeholder}",
}
UPLOAD_DIR = "/var/www/html/uploads"


def norm(path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return posixpath.normpath(path)


def fs_read(path: str) -> str:
    path = path.strip()
    if path.startswith("php://filter"):
        m = re.search(r"resource=(.+)$", path)
        target = norm(m.group(1)) if m else ""
        data = FS.get(target, "")
        if "base64" in path:
            return base64.b64encode(data.encode()).decode()
        return data
    p = norm(path)
    if p in FS:
        return FS[p]
    raise FileNotFoundError(f"no such file: {p}")


def fs_write(path: str, data: str):
    FS[norm(path)] = data


def fs_exists(path: str) -> bool:
    return norm(path) in FS


def fs_list(directory: str):
    d = norm(directory).rstrip("/") + "/"
    names = set()
    for p in FS:
        if p.startswith(d):
            rest = p[len(d):]
            names.add(rest.split("/")[0])
    return sorted(names)


# ------------------------------------------------------------------ 假 shell

_CMD_HELP = {
    "id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
    "whoami": "www-data",
    "pwd": "/var/www/html",
    "uname": "Linux seclab-sim 6.1.0-sim #1 SMP x86_64 GNU/Linux",
}


def _fetch_entity(uri: str) -> str:
    if uri.startswith("file://"):
        try:
            return fs_read(uri[7:])
        except FileNotFoundError:
            return ""
    status, _, body = net_fetch(uri)
    return body if status < 400 else ""


def _run_one(part: str) -> str:
    if ">" in part:
        left, right = part.split(">", 1)
        out = _run_one(left.strip())
        fs_write(right.strip(), out)
        return ""
    argv = part.split()
    if not argv:
        return ""
    cmd = argv[0]
    if cmd in _CMD_HELP:
        return _CMD_HELP[cmd]
    if cmd == "echo":
        return " ".join(argv[1:])
    if cmd == "cat":
        if len(argv) < 2:
            return "cat: missing operand"
        try:
            return fs_read(argv[1])
        except FileNotFoundError:
            return f"cat: {argv[1]}: No such file or directory"
    if cmd == "ls":
        d = argv[1] if len(argv) > 1 else "."
        return "  ".join(fs_list(d)) or ""
    if cmd == "sleep":
        try:
            time.sleep(min(float(argv[1]), 5))
        except (IndexError, ValueError):
            return "sleep: invalid time interval"
        return ""
    if cmd == "ping":
        host = argv[-1]
        return f"PING {host} ({host}) 56(84) bytes of data.\n64 bytes from {host}: icmp_seq=1 ttl=64 time=0.045 ms"
    if cmd == "nslookup":
        host = argv[-1]
        return f"Server:  10.0.0.2\nAddress: 10.0.0.2#53\n\nName:    {host}"
    if cmd == "curl":
        url = argv[-1]
        status, _, body = net_fetch(url)
        return body if status < 400 else f"curl: (22) HTTP {status}"
    return f"sh: {cmd}: command not found"


def shell(command: str) -> str:
    """把用户可控字符串拼进命令后交给它 —— 分隔符语义是真实实现的。"""
    command = command.replace("${IFS}", " ").replace("$IFS", " ")
    out = []
    for part in re.split(r";|\n|&&|\|\|", command):
        part = part.strip()
        if part:
            out.append(_run_one(part))
    return "\n".join(x for x in out if x)


# ------------------------------------------------------------------ 虚拟网络

HOSTS: dict[str, dict] = {
    "intranet.local": {
        "/admin": (200, {}, "内网管理台 · 订单总数 1,204<br>FLAG{intranet-placeholder}"),
        "/": (200, {}, "intranet.local 内部站点"),
    },
    "127.0.0.1": {
        "/": (200, {}, "localhost 上的调试服务"),
        "/flag": (200, {}, "FLAG{localhost-placeholder}"),
    },
    "169.254.169.254": {
        "/latest/meta-data/": (200, {}, "ami-id\ninstance-id\niam/"),
        "/latest/meta-data/iam/security-credentials/": (200, {}, "seclab-ec2-role"),
        "/latest/meta-data/iam/security-credentials/seclab-ec2-role": (
            200,
            {},
            '{"AccessKeyId":"ASIA-SIM","SecretAccessKey":"sim-secret","Token":"FLAG{meta-placeholder}"}',
        ),
    },
    "share.seclab.local": {
        "/redirect": (302, {"Location": "http://intranet.local/admin"}, ""),
        "/": (200, {}, "分享站：/redirect?to=http://intranet.local/admin"),
    },
    "attacker.local": {"/": (200, {}, "attacker 服务器已收到请求")},
}


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower()
    if host in ("localhost", "127.0.0.1", "127.1", "0.0.0.0", "[::1]", "::1"):
        return "127.0.0.1"
    if re.fullmatch(r"\d+", host):
        try:
            n = int(host)
            if n == 2130706433:
                return "127.0.0.1"
        except ValueError:
            pass
    return host


def net_fetch(url: str, follow: bool = True, depth: int = 0):
    """返回 (status, headers, body)。只查虚拟表，不发起真实请求。"""
    u = urlparse(url if "://" in url else "http://" + url)
    host = normalize_host(u.hostname or "")
    path = u.path or "/"
    if host == "attacker.local":
        STATE_LOG.append(f"GET {url}")
        return 200, {}, "ok"
    site = HOSTS.get(host)
    if not site:
        return 404, {}, f"cannot resolve {host}"
    entry = site.get(path) or site.get("/")
    if not entry:
        return 404, {}, "not found"
    status, headers, body = entry
    if status in (301, 302, 303, 307) and follow and depth < 3:
        loc = headers.get("Location", "")
        if loc:
            return net_fetch(loc, follow=True, depth=depth + 1)
    return status, headers, body


STATE_LOG: list[str] = []


# ------------------------------------------------------------------ 模板引擎


class Obj:
    """给模板用的对象模型：支持属性访问与下标访问。"""

    def __init__(self, **kw):
        self.__dict__.update(kw)

    def get(self, key, default=None):
        return self.__dict__.get(key, default)

    def __getitem__(self, key):
        return self.__dict__.get(key)


def _resolve(node, ctx):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return ctx.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, ctx)
        if isinstance(base, dict):
            return base.get(node.attr)
        return getattr(base, node.attr, None)
    if isinstance(node, ast.Subscript):
        base = _resolve(node.value, ctx)
        key = _resolve(node.slice, ctx)
        try:
            return base[key]
        except Exception:
            return None
    if isinstance(node, ast.BinOp):
        a, b = _resolve(node.left, ctx), _resolve(node.right, ctx)
        try:
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if isinstance(node.op, ast.Div):
                return a / b
            if isinstance(node.op, ast.Mod):
                return a % b
        except Exception:
            return None
    if isinstance(node, ast.UnaryOp):
        v = _resolve(node.operand, ctx)
        if isinstance(node.op, ast.USub):
            return -v
        return v
    return None


def eval_expr(expr: str, ctx: dict):
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError:
        return "语法错误"
    return _resolve(tree.body, ctx)


def render_template(template: str, ctx: dict) -> str:
    def repl(m):
        val = eval_expr(m.group(1), ctx)
        return "" if val is None else str(val)

    return re.sub(r"\{\{(.*?)\}\}", repl, template, flags=re.S)


# ------------------------------------------------------------------ XML 解析

_ENT = re.compile(r'<!ENTITY\s+(%?)\s*(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', re.S)


def parse_xml(xml: str, allow_external=True):
    """解析 DOCTYPE 中的外部实体。allow_external=False 时只做普通转义还原。"""
    entities: dict[str, str] = {}
    if allow_external:
        decls = [(m.group(1) == "%", m.group(2), m.group(3)) for m in _ENT.finditer(xml)]
        # 1) 先解析参数实体（读文件 / 发请求）
        for is_param, name, uri in decls:
            if not is_param:
                continue
            entities[name] = _fetch_entity(uri)
        # 2) 再把 %name; 代入其它实体的 URI（OOB 的关键一步），代入后再发请求
        for is_param, name, uri in decls:
            if is_param:
                continue
            resolved = uri
            for _ in range(4):
                for ek, ev in entities.items():
                    resolved = resolved.replace(f"%{ek};", ev)
            entities[name] = _fetch_entity(resolved)
    body = re.sub(r"<!DOCTYPE[^>]*\[.*?\]>", "", xml, flags=re.S)
    body = re.sub(r"<!DOCTYPE.*?>", "", body, flags=re.S)
    body = re.sub(r"<!ENTITY.*?>", "", body, flags=re.S)

    def sub(m):
        return entities.get(m.group(1), m.group(0))

    return re.sub(r"&(\w+);", sub, body)


# ------------------------------------------------------------------ JWT

STRONG_KEY = "k9Xr2!vQ8pLm4#Tz"
WEAK_KEY = "secret"
WORDLIST = ["123456", "password", "admin", "secret", "jwt", "key", "letmein", "qwerty"]


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def jwt_encode(payload: dict, key: str, alg: str = "HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    h64 = b64e(json.dumps(header, separators=(",", ":")).encode())
    p64 = b64e(json.dumps(payload, separators=(",", ":")).encode())
    signing = f"{h64}.{p64}".encode()
    if alg == "none":
        return f"{h64}.{p64}."
    sig = hmac.new(key.encode(), signing, hashlib.sha256).digest()
    return f"{h64}.{p64}.{b64e(sig)}"


def jwt_decode(token: str, key: str, allow_none=False):
    """返回 (ok, header, payload)。"""
    parts = token.split(".")
    if len(parts) != 3:
        return False, {}, {}
    try:
        header = json.loads(b64d(parts[0]))
        payload = json.loads(b64d(parts[1]))
    except Exception:
        return False, {}, {}
    alg = header.get("alg")
    if alg == "none":
        return (allow_none, header, payload)
    signing = f"{parts[0]}.{parts[1]}".encode()
    expect = b64e(hmac.new(key.encode(), signing, hashlib.sha256).digest())
    return hmac.compare_digest(expect, parts[2]), header, payload


# ------------------------------------------------------------------ 受害者浏览器模拟


def build_victim_request(payload_html: str):
    """从攻击者页面里找出要发的请求：<img src> 或 <form action method>。"""
    img = re.search(r'<img[^>]+src=["\']([^"\']+)["\']', payload_html, re.I)
    if img:
        return "GET", img.group(1), {}
    form = re.search(r"<form[^>]*>", payload_html, re.I)
    if form:
        tag = form.group(0)
        action = re.search(r'action=["\']([^"\']*)["\']', tag, re.I)
        method = re.search(r'method=["\']([^"\']*)["\']', tag, re.I)
        action = action.group(1) if action else "/"
        method = (method.group(1) if method else "get").upper()
        fields = {}
        for m in re.finditer(
            r'<input[^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']',
            payload_html,
            re.I,
        ):
            fields[m.group(1)] = m.group(2)
        for m in re.finditer(
            r'<input[^>]*value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']+)["\']',
            payload_html,
            re.I,
        ):
            fields.setdefault(m.group(2), m.group(1))
        return method, action, fields
    return None, None, None
