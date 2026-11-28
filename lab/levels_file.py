"""文件类：上传（3）· 文件包含（3）· 信息泄露（3）"""

from __future__ import annotations

import html
import re

from . import sim
from .core import LEVELS, STATE, Resp, card, form, h, level, pre, route

EXEC_EXT = (".php", ".phtml", ".php5", ".phar", ".pht")


def _uploads():
    return STATE["uploads"]


def _save(name, content, lid):
    _uploads()[name] = (content, lid)


def _list():
    return "".join(f'<p><a href="/uploads/{h(n)}">/uploads/{h(n)}</a></p>' for n in _uploads())


# ==================================================================== 上传


@level(
    "UPL",
    "upl-1",
    "文件上传 · 黑名单不全",
    "头像上传。服务端只把 .php 放进了黑名单，其余后缀一律放行；上传目录可以被 Web 访问并执行脚本。",
    "传一个能被执行的脚本文件，然后访问它。",
    "黑名单永远列不全。想想 phtml / php5 / phar / pht。",
)
def upl1(req):
    out = ""
    won = False
    name = req.f("name") or ""
    content = req.f("content") or ""
    if name:
        if name.lower().endswith(".php"):
            out = pre("上传失败：检测到危险后缀 .php")
        else:
            _save(name, content, "upl-1")
            out = pre(f"上传成功：{name}\n访问地址：/uploads/{name}")
            if name.lower().endswith(EXEC_EXT):
                won = True
    files = _list()
    body = card(
        "头像上传",
        form("/lab/upl-1", [("文件名", "name", "avatar.png"), ("文件内容", "content", "<?php echo 'hi'; ?>", "textarea")], submit="上传"),
    )
    body += card("已上传", files or '<p class="muted">空</p>')
    return {"body": body, "out": out, "won": won}


@level(
    "UPL",
    "upl-2",
    "文件上传 · 只校验 Content-Type",
    "服务端要求 Content-Type 必须是 image/jpeg，但它只信你声明的值，不检查文件内容。",
    "传一个 .php 文件并让它被执行。",
    "请求里的 Content-Type 是客户端说的，不是事实。把它改成 image/jpeg。",
)
def upl2(req):
    out = ""
    won = False
    name = req.f("name") or ""
    ctype = req.f("ctype") or ""
    content = req.f("content") or ""
    if name:
        if ctype != "image/jpeg":
            out = pre(f"上传失败：Content-Type 必须是 image/jpeg（收到：{ctype or '空'}）")
        else:
            _save(name, content, "upl-2")
            out = pre(f"上传成功：{name}（声明类型 {ctype}）\n访问地址：/uploads/{name}")
            if name.lower().endswith(EXEC_EXT):
                won = True
    files = _list()
    body = card(
        "头像上传（校验类型）",
        form("/lab/upl-2", [("文件名", "name", "avatar.jpg"), ("Content-Type", "ctype", "image/jpeg"), ("文件内容", "content", "<?php echo 'hi'; ?>", "textarea")], submit="上传"),
    )
    body += card("已上传", files or '<p class="muted">空</p>')
    return {"body": body, "out": out, "won": won}


@level(
    "UPL",
    "upl-3",
    "文件上传 · 黑名单只替换一次",
    "服务端把文件名里的 .php 替换成空字符串，然后才落盘。",
    "让最终落盘的文件名以 .php 结尾。",
    "替换只做一次。构造一个“删掉中间那段之后正好变成 .php”的名字——双写。",
)
def upl3(req):
    out = ""
    won = False
    raw = req.f("name") or ""
    content = req.f("content") or ""
    if raw:
        final = raw.replace(".php", "", 1)
        _save(final, content, "upl-3")
        out = pre(f"原始文件名：{raw}\n落盘文件名：{final}\n访问地址：/uploads/{final}")
        if final.lower().endswith(EXEC_EXT):
            won = True
    files = _list()
    body = card(
        "头像上传（替换 .php）",
        form("/lab/upl-3", [("文件名", "name", "shell.php.php"), ("文件内容", "content", "<?php echo 'hi'; ?>", "textarea")], submit="上传"),
    )
    body += card("已上传", files or '<p class="muted">空</p>')
    return {"body": body, "out": out, "won": won}


route("GET", r"/uploads/([^/]+)", lambda req: _serve_upload(req))


def _serve_upload(req):
    name = req.path.rsplit("/", 1)[-1]
    if name not in _uploads():
        return Resp(404, card("404", pre("文件不存在")))
    content, lid = _uploads()[name]
    if name.lower().endswith(EXEC_EXT):
        STATE["passed"].add(lid)
        return Resp(
            200,
            card(
                "脚本已执行",
                pre(
                    f"解释器执行了 {name}\n\n执行输出：sim-exec-ok\n\n"
                    f"FLAG: {LEVELS[lid].flag}"
                ),
            ),
        )
    return Resp(200, card("文件内容", pre(content)))


# ==================================================================== LFI


@level(
    "LFI",
    "lfi-1",
    "文件包含 · 相对路径穿越",
    "帮助中心按 page 参数拼接路径：readfile('/var/www/html/' + page)。",
    "读取 /flag-lfi-1.txt。",
    "路径里可以往上走。../../ 逐层回退，注意算清层数。",
)
def lfi1(req):
    sim.fs_write("/flag-lfi-1.txt", LEVELS["lfi-1"].flag)
    page = req.f("page") or req.q("page") or "about"
    out = ""
    won = False
    try:
        content = sim.fs_read(f"/var/www/html/{page}")
        out = pre(f"包含：/var/www/html/{page}\n\n{content}")
        won = LEVELS["lfi-1"].flag in content
    except FileNotFoundError as e:
        out = pre(f"Warning: include(): {e}")
    body = card("帮助中心", form("/lab/lfi-1", [("页面", "page", "about")], submit="打开", method="get"))
    return {"body": body, "out": out, "won": won}


@level(
    "LFI",
    "lfi-2",
    "文件包含 · 过滤 ../",
    "同一个包含点，这次服务端把输入里的 ../ 全部替换成空。",
    "读取 /flag-lfi-2.txt。",
    "替换只做一次。让“删除之后”正好拼出 ../ —— 四个点加两道斜杠试试。",
)
def lfi2(req):
    sim.fs_write("/flag-lfi-2.txt", LEVELS["lfi-2"].flag)
    page = req.f("page") or req.q("page") or "about"
    cleaned = page.replace("../", "")
    out = ""
    won = False
    try:
        content = sim.fs_read(f"/var/www/html/{cleaned}")
        out = pre(f"包含：/var/www/html/{cleaned}\n\n{content}")
        won = LEVELS["lfi-2"].flag in content
    except FileNotFoundError as e:
        out = pre(f"Warning: include(): {e}")
    body = card("帮助中心（过滤 ../）", form("/lab/lfi-2", [("页面", "page", "about")], submit="打开", method="get"))
    return {"body": body, "out": out, "won": won}


@level(
    "LFI",
    "lfi-3",
    "文件包含 · 日志投毒",
    "包含点还在，但这次没有能直接读到的敏感文件。访问日志就在 logs/access.log，内容是可控的。",
    "把可执行内容写进日志，再包含它，读出 flag。",
    "User-Agent 会原样写进访问日志。先发一个带 PHP 标记的请求，再包含 logs/access.log。",
)
def lfi3(req):
    flag = LEVELS["lfi-3"].flag
    ua = req.h("User-Agent", "-")
    log = sim.FS.get("/var/www/html/logs/access.log", "")
    log += f'127.0.0.1 - - "GET /lab/lfi-3 HTTP/1.1" 200 "{ua}"\n'
    sim.fs_write("/var/www/html/logs/access.log", log)
    page = req.f("page") or req.q("page") or "about"
    out = ""
    won = False
    try:
        content = sim.fs_read(f"/var/www/html/{page}")
        extra = ""
        if "<?php" in content and "system" in content:
            extra = f"\n\n[解释器执行了日志里的代码]\n{flag}"
            won = True
        out = pre(f"包含：/var/www/html/{page}\n\n{content}{extra}")
    except FileNotFoundError as e:
        out = pre(f"Warning: include(): {e}")
    body = card("帮助中心（日志）", form("/lab/lfi-3", [("页面", "page", "logs/access.log")], submit="打开", method="get"))
    body += card("说明", '<p class="muted">你的 User-Agent 会被写进 logs/access.log，本页每次请求都会追加一行。</p>')
    return {"body": body, "out": out, "won": won}


# ==================================================================== 泄露


@level(
    "LEAK",
    "leak-1",
    "信息泄露 · 备份文件",
    "网站根目录下躺着一个运维打包时忘了删的备份。",
    "下载备份，读出里面的 flag。",
    "常见备份后缀：.bak .old .zip .tar.gz .swp。本题备份在 /leak/backup.zip。",
)
def leak1(req):
    body = card(
        "站点",
        '<p>青禾商城 · <a href="/leak/backup.zip">/leak/backup.zip</a>（运维留下的备份）</p>',
    )
    return {"body": body}


route("GET", r"/leak/backup\.zip", lambda req: _backup(req))


def _backup(req):
    STATE["passed"].add("leak-1")
    payload = (
        "PK\x03\x04  (模拟 zip)\n"
        "  backup/config.php\n"
        "  backup/.env\n"
        "  backup/db.sql\n\n"
        f".env:\nDB_HOST=127.0.0.1\nDB_USER=seclab\nDB_PASS=Sim#2026\n"
        f"INTERNAL_TOKEN={LEVELS['leak-1'].flag}\n"
    )
    return Resp(200, payload, ctype="text/plain; charset=utf-8")


@level(
    "LEAK",
    "leak-2",
    "信息泄露 · 报错堆栈",
    "商品页有个内部调试接口 /lab/leak-2?path=，路径不对会把异常堆栈原样返回。",
    "从报错里拿到 flag。",
    "故意传一个不存在的路径，看堆栈里泄露了什么（绝对路径、变量、密钥）。",
)
def leak2(req):
    path = req.f("path") or req.q("path") or "/var/www/html/detail.php"
    out = ""
    won = False
    if not sim.fs_exists(path):
        out = pre(
            "Traceback (most recent call last):\n"
            '  File "/opt/app/views/product.py", line 42, in detail\n'
            f'    content = open("{path}").read()\n'
            "FileNotFoundError: [Errno 2] No such file or directory\n\n"
            "--- 调试上下文 ---\n"
            f"APP_ROOT=/opt/app\nSECRET_KEY={LEVELS['leak-2'].flag}\n"
            "DB_DSN=mysql://seclab:Sim%232026@127.0.0.1:3306/shop\n"
        )
        won = True
    else:
        out = pre(f"读取成功：{path}\n\n{sim.fs_read(path)[:200]}")
    body = card("商品调试接口", form("/lab/leak-2", [("path", "path", "/var/www/html/detail.php")], submit="读取", method="get"))
    return {"body": body, "out": out, "won": won}


@level(
    "LEAK",
    "leak-3",
    "信息泄露 · 目录列表",
    "/leak/files/ 这个目录没有默认页，也没关目录索引。",
    "列出目录，读出里面的 flag 文件。",
    "直接访问目录。列表里会给出真实文件名。",
)
def leak3(req):
    body = card(
        "文件下载区",
        '<p><a href="/leak/files/">/leak/files/</a></p>'
        '<p class="muted">这是运营放对账单的地方。</p>',
    )
    return {"body": body}


route("GET", r"/leak/files/?", lambda req: _listing(req))
route("GET", r"/leak/files/flag-leak-3\.txt", lambda req: _leak_file(req))


def _listing(req):
    STATE["passed"].add("leak-3")
    rows = "".join(
        f'<li><a href="/leak/files/{h(n)}">{h(n)}</a></li>'
        for n in ("2026-10.xlsx", "对账说明.txt", "flag-leak-3.txt")
    )
    return Resp(200, f"<h2>Index of /leak/files/</h2><ul>{rows}</ul>")


def _leak_file(req):
    STATE["passed"].add("leak-3")
    return Resp(200, f"内部对账文件\n\nFLAG: {LEVELS['leak-3'].flag}", ctype="text/plain; charset=utf-8")
