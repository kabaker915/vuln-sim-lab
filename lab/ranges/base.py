"""实训区框架：三套可整站浏览的仿真资产 + 发现记录。

设计：
- 站点是"真页面"，导航齐全，前台后台都能点。
- 哪里有问题不告诉，玩家自己找。
- 服务端在真实动作发生时判定"这一处被发现了"，记录并回显（分类 + 为什么 + 怎么修）。
"""

from __future__ import annotations

import html
import re

from ..core import STATE, Resp

h = html.escape


class Finding:
    def __init__(self, fid, title, category, why, fix):
        self.id = fid
        self.title = title
        self.category = category
        self.why = why
        self.fix = fix


class Site:
    def __init__(self, sid, name, en, tag, story, accent, home_note):
        self.id = sid
        self.name = name
        self.en = en
        self.tag = tag
        self.story = story
        self.accent = accent
        self.home_note = home_note
        self.findings: list[Finding] = []
        self.routes: list[tuple[str, re.Pattern, object]] = []
        self.users: dict[str, dict] = {}

    def finding(self, fid, title, category, why, fix):
        self.findings.append(Finding(fid, title, category, why, fix))

    def page(self, method, pattern):
        def deco(fn):
            self.routes.append((method, re.compile("^" + pattern + "$"), fn))
            return fn

        return deco


SITES: dict[str, Site] = {}


def site(sid, name, en, tag, story, accent, home_note):
    s = Site(sid, name, en, tag, story, accent, home_note)
    SITES[sid] = s
    return s


def found_set():
    return STATE.setdefault("range_found", set())


def mark(req, s: Site, fid: str) -> bool:
    f = next((x for x in s.findings if x.id == fid), None)
    if not f:
        return False
    if fid in found_set():
        return False
    found_set().add(fid)
    req.sess["flash"] = f"已记录：{f.title}（{f.category}）"
    return True


def flash(req):
    msg = req.sess.pop("flash", "")
    if not msg:
        return ""
    return f'<div class="r-flash"><b>+1</b> {h(msg)}</div>'


def progress(s: Site):
    got = sum(1 for f in s.findings if f.id in found_set())
    return got, len(s.findings)


RANGE_CSS = """
.r-wrap{max-width:1080px;margin:0 auto;padding:22px 26px 60px}
.r-top{display:flex;align-items:center;gap:14px;padding:14px 26px;border-bottom:1px solid var(--line);background:#12151b}
.r-brand{font-weight:500;font-size:15px;letter-spacing:.6px}
.r-brand span{color:var(--muted);font-size:12px;margin-left:8px;letter-spacing:2px}
.r-nav{display:flex;gap:16px;margin-left:auto;font-size:13px}
.r-nav a{color:var(--muted)}
.r-nav a.on{color:var(--acc)}
.r-hero{border:1px solid var(--line);border-radius:12px;padding:22px 24px;margin:0 0 18px;background:#141821}
.r-hero h1{font-size:22px;margin:0 0 6px;font-weight:500}
.r-hero p{color:var(--muted);margin:0;font-size:13px}
.r-cols{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:14px}
.r-item{border:1px solid var(--line);border-radius:10px;padding:14px;background:#141821}
.r-item b{display:block;font-weight:500;margin-bottom:4px}
.r-item span{color:var(--muted);font-size:12.5px}
.r-table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
.r-table th,.r-table td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left}
.r-table th{color:var(--muted);font-weight:500}
.r-flash{border:1px solid #14532d;background:#0f1c15;color:#86efac;border-radius:9px;padding:10px 14px;margin:0 0 14px;font-size:13px}
.r-flash b{color:#4ade80}
.r-meter{font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:3px 10px}
.r-btn{display:inline-block;background:#1f6feb;color:#fff;border:0;border-radius:7px;padding:8px 15px;font-size:13px;cursor:pointer;text-decoration:none}
.r-btn.ghost{background:#1c2029;color:var(--text);border:1px solid var(--line)}
.r-input{background:#0d1014;border:1px solid var(--line);color:var(--text);padding:8px 10px;border-radius:7px;font-family:var(--mono);font-size:13px;width:100%;margin-top:5px}
label.r-lab{display:block;color:var(--muted);font-size:13px;margin:10px 0}
.r-pre{background:#0b0d11;border:1px solid var(--line);border-radius:8px;padding:10px 12px;white-space:pre-wrap;font-family:var(--mono);font-size:12.5px;color:#c9d1d9;margin:8px 0}
.r-note{color:var(--muted);font-size:12.5px}
.r-found{display:grid;gap:10px}
.r-card{border:1px solid var(--line);border-radius:10px;padding:14px;background:#141821}
.r-card.ok{border-color:#14532d;background:#0f1c15}
.r-card h4{margin:0 0 6px;font-size:14px;font-weight:500}
.r-card p{margin:4px 0;font-size:13px;color:var(--muted)}
.r-tag{font-size:11px;border:1px solid var(--line);border-radius:999px;padding:1px 8px;color:var(--muted);margin-left:6px}
.r-foot{border-top:1px solid var(--line);margin-top:26px;padding-top:14px;color:var(--muted);font-size:12px}
"""


def render(req, s: Site, inner: str, active: str = "", extra_css: str = ""):
    got, total = progress(s)
    acc = s.accent
    nav = [
        ("/r/" + s.id, "首页", "home"),
        ("/r/" + s.id + "/books" if s.id == "shop" else "/r/" + s.id + "/list", "全部", "list"),
        ("/r/" + s.id + "/orders" if s.id == "shop" else "/r/" + s.id + "/records", "我的", "mine"),
        ("/r/" + s.id + "/admin", "后台", "admin"),
        ("/r/" + s.id + "/found", f"记录 {got}/{total}", "found"),
    ]
    links = "".join(
        f'<a class="{"on" if key == active else ""}" href="{u}">{h(t)}</a>' for u, t, key in nav
    )
    body = f"""
<div class="r-top">
  <div class="r-brand">{h(s.name)}<span>{h(s.en)}</span></div>
  <div class="r-nav">{links}<a href="/r">↩ 实训区</a></div>
</div>
<div class="r-wrap" style="--acc:{acc}">
{flash(req)}
{inner}
<div class="r-foot">仿真资产 · {h(s.tag)} · 全部数据为模拟，不对应任何真实机构</div>
</div>
<style>{RANGE_CSS}{extra_css}</style>"""
    return Resp(200, _shell(body))


def _shell(body):
    from ..core import CSS

    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>实训区 · SecLab Sim</title>
<style>{CSS}</style></head><body style="display:block">{body}</body></html>"""


def home():
    cards = []
    for s in SITES.values():
        got, total = progress(s)
        cards.append(
            f"""<a class="r-card" href="/r/{s.id}" style="text-decoration:none;color:inherit">
            <h4 style="color:{s.accent}">{h(s.name)} <span class="r-tag">{h(s.en)}</span></h4>
            <p>{h(s.tag)}</p>
            <p>{h(s.story)}</p>
            <p style="color:var(--text)">{total} 处待发现 · 已挖到 {got} / {total}</p></a>"""
        )
    total_all = sum(len(s.findings) for s in SITES.values())
    got_all = sum(1 for s in SITES.values() for f in s.findings if f.id in found_set())
    inner = f"""
<div class="r-hero"><h1>实训区 · 实战场</h1>
<p>三处可整站浏览的仿真资产：书店、医院挂号、企业 OA。前台后台都是真页面，哪里有问题不告诉你，自己找。</p>
<p style="margin-top:8px">当前模式：实训区（自主发现 · 只记录挖到什么）　总计 {total_all} 处，已挖到 {got_all}</p></div>
<div class="r-cols" style="grid-template-columns:repeat(auto-fill,minmax(280px,1fr))">{''.join(cards)}</div>
<div class="r-note" style="margin-top:16px">判定方式：动作真实发生才算——例如真的打开了别人的订单、真的让金额变成负数、真的读到了站点根之外的文件。</div>
"""
    return Resp(200, _shell(f'<div class="r-top"><div class="r-brand">SecLab Sim<span>RANGE</span></div><div class="r-nav"><a href="/">↩ 关卡目录</a></div></div><div class="r-wrap">{inner}</div><style>{RANGE_CSS}</style>'))


def found_page(s: Site, req=None):
    got, total = progress(s)
    rows = []
    for f in s.findings:
        if f.id in found_set():
            rows.append(
                f"""<div class="r-card ok"><h4>{h(f.title)}<span class="r-tag">{h(f.category)}</span></h4>
                <p>为什么算：{h(f.why)}</p><p>怎么修：{h(f.fix)}</p></div>"""
            )
        else:
            rows.append(
                f"""<div class="r-card"><h4 style="color:var(--muted)">未发现</h4>
                <p>这一处还在站点里，没有任何提示。</p></div>"""
            )
    inner = f"""<div class="r-hero"><h1>发现记录 · {h(s.name)}</h1>
    <p>已挖到 {got} / {total}。只记录你真的做到的动作，不记录猜测。</p></div>
    <div class="r-found">{''.join(rows)}</div>"""
    return render(req, s, inner, "found")


def dispatch(req):
    if req.path == "/r" or req.path == "/r/":
        return home()
    m = re.match(r"^/r/([a-z]+)(/.*)?$", req.path)
    if not m:
        return None
    sid = m.group(1)
    s = SITES.get(sid)
    if not s:
        return None
    rest = m.group(2) or "/"
    for method, rx, fn in s.routes:
        if method != req.method:
            continue
        mm = rx.match(rest)
        if mm:
            out = fn(req, *mm.groups())
            if isinstance(out, Resp):
                return out
            return render(req, s, out, getattr(fn, "_active", ""))
    return render(
        req,
        s,
        f"""<div class="r-hero"><h1>404</h1><p>这个地址不存在：{h(rest)}</p></div>
        <p><a class="r-btn ghost" href="/r/{s.id}">回站点首页</a></p>""",
    )


# ------------------------------------------------------------------ 通用组件


def tbl(headers, rows):
    head = "".join(f"<th>{h(x)}</th>" for x in headers)
    body = ""
    for r in rows:
        body += "<tr>" + "".join(f"<td>{x if isinstance(x, str) and x.startswith('<') else h(str(x))}</td>" for x in r) + "</tr>"
    return f'<table class="r-table"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def field(label, name, value="", kind="text"):
    if kind == "textarea":
        return f'<label class="r-lab">{h(label)}<textarea class="r-input" name="{name}" rows="3">{h(value)}</textarea></label>'
    return f'<label class="r-lab">{h(label)}<input class="r-input" name="{name}" value="{h(str(value))}"></label>'


def post_form(action, inner, submit="提交"):
    return f'<form method="post" action="{action}">{inner}<button class="r-btn" type="submit">{h(submit)}</button></form>'


def get_form(action, inner, submit="查询"):
    return f'<form method="get" action="{action}">{inner}<button class="r-btn" type="submit">{h(submit)}</button></form>'


def avatar_color(name):
    return "#" + "".join(f"{(ord(c) * 37) % 200 + 40:02x}" for c in (name or "x")[:3])
