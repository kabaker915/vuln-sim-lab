"""实训资产三：云启企业 OA（15 处）"""

from __future__ import annotations

import base64
import threading
import time

from .. import sim
from ..core import Resp
from . import base
from .base import field, get_form, mark, post_form

SITE = base.site(
    "office",
    "云启企业 OA",
    "YUNQI OFFICE",
    "科技公司 · 内部 OA",
    "考勤、报销、公告、员工资料、管理员后台。页面都是真的能点开的，哪里有问题自己判断。",
    "#a78bfa",
    "",
)

SECRET = "OA-SECRET-4b8e"

STAFF = {
    "emp001": {"name": "陈默", "eid": "emp001", "dept": "研发", "role": "employee", "pwd": "chenmo2026", "salary": "18K"},
    "emp002": {"name": "苏晴", "eid": "emp002", "dept": "市场", "role": "employee", "pwd": "suqing2026", "salary": "16K"},
    "emp003": {"name": "李维", "eid": "emp003", "dept": "研发", "role": "employee", "pwd": "liwei2026", "salary": "21K"},
    "admin": {"name": "管理员", "eid": "admin", "dept": "行政", "role": "admin", "pwd": "admin", "salary": "-"},
}
EXPENSES = {
    "E-2001": {"eid": "emp001", "item": "差旅 · 石家庄→深圳", "amount": 1860.0, "status": "待审批"},
    "E-2002": {"eid": "emp002", "item": "客户招待", "amount": 640.0, "status": "待审批"},
    "E-2003": {"eid": "emp003", "item": "设备采购 · 显示器", "amount": 1299.0, "status": "已通过"},
}
NOTICES = [
    ("行政部", "本周五下午全员消防演练，请提前十分钟下楼。"),
    ("技术委员会", "内网 Git 服务周六凌晨升级，注意提前推送。"),
]
SUBMIT_STATE = {"count": 0}
LOCK = threading.Lock()

SITE.finding("oa-01", "管理后台未授权访问", "未授权访问", "后台路由没有角色校验。", "后台统一鉴权。")
SITE.finding("oa-02", "员工资料可越权查看", "水平越权", "按工号查询，未校验本人。", "以会话身份为准。")
SITE.finding("oa-03", "报销单可越权查看", "水平越权", "同上，只按单号查。", "查询后校验归属。")
SITE.finding("oa-04", "普通员工可审批报销", "垂直越权", "审批接口没有角色校验。", "写操作校验角色 + 状态机。")
SITE.finding("oa-05", "公告区存储型 XSS", "XSS", "公告内容落库后未转义渲染。", "输出转义 + 富文本白名单。")
SITE.finding("oa-06", "头像上传可传可执行后缀", "文件上传", "只拦了 .php。", "白名单 + 目录禁执行。")
SITE.finding("oa-07", "报表导出命令注入", "命令注入", "导出参数拼进 shell。", "不调用 shell，参数分离。")
SITE.finding("oa-08", "头像链接抓取 SSRF", "SSRF", "服务端替用户抓取任意 URL。", "地址白名单 + 解析后校验 IP。")
SITE.finding("oa-09", "报销 XML 导入存在 XXE", "XXE", "解析器允许外部实体。", "禁用 DTD 与外部实体。")
SITE.finding("oa-10", "公告模板存在 SSTI", "SSTI", "用户输入被当模板表达式求值。", "用户输入只作变量传入。")
SITE.finding("oa-11", "偏好设置 Cookie 反序列化", "反序列化", "Cookie 里的对象被直接还原并信任 role。", "不反序列化不可信数据。")
SITE.finding("oa-12", "站点根目录有备份包", "信息泄露", "备份未移出 Web 目录。", "备份移出根目录。")
SITE.finding("oa-13", "文件区可列目录", "信息泄露", "目录索引未关闭。", "关闭 autoindex。")
SITE.finding("oa-14", "管理员使用弱口令", "弱口令", "admin / admin。", "强口令 + 限速 + MFA。")
SITE.finding("oa-15", "报销可并发重复提交", "竞态条件", "先查后写，无幂等控制。", "幂等键 + 唯一约束。")


class Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def __getitem__(self, k):
        return self.__dict__.get(k)


def unserialize(text):
    if not text.startswith("OBJ|"):
        raise ValueError("格式错误")
    _, cls, body = text.split("|", 2)
    fields = dict(kv.split("=", 1) for kv in body.split(";") if "=" in kv)
    return cls, fields


def who(req):
    u = req.sess.get("oa_user")
    if not u:
        return None
    d = dict(STAFF.get(u, {}))
    if not d:
        return None
    d["username"] = u
    if req.c("oa_role"):
        d["role"] = req.c("oa_role")
    return d


def topbar(req):
    u = who(req)
    if not u:
        return '<p class="r-note">未登录 · <a href="/r/office/login">登录</a></p>'
    return f'<p class="r-note">当前身份：{base.h(u["name"])}（{base.h(u.get("role","employee"))}） · <a href="/r/office/logout">退出</a></p>'


@SITE.page("GET", r"/")
def home(req):
    return f"""<div class="r-hero"><h1>云启企业 OA</h1><p>考勤、报销、公告、员工资料，一个入口全都有。</p></div>
{topbar(req)}
<div class="r-cols">
  <a class="r-item" href="/r/office/employee/emp001"><b>员工资料</b><span>通讯录</span></a>
  <a class="r-item" href="/r/office/expense/E-2001"><b>我的报销</b><span>E-2001</span></a>
  <a class="r-item" href="/r/office/notice"><b>公告</b><span>行政 / 技术</span></a>
  <a class="r-item" href="/r/office/admin"><b>管理后台</b><span>行政专用</span></a>
</div>
<p style="margin-top:16px"><a class="r-btn ghost" href="/r/office/me">个人中心</a></p>"""


@SITE.page("GET", r"/login")
def login_get(req):
    return f"""<div class="r-hero"><h1>企业登录</h1><p>用工号登录。</p></div>
{topbar(req)}
<div class="r-card"><form method="post" action="/r/office/login">
{field("工号", "u", "emp001")}
{field("口令", "p", "")}
<button class="r-btn" type="submit">登录</button></form></div>"""


@SITE.page("POST", r"/login")
def login_post(req):
    u, p = req.f("u"), req.f("p")
    if u in STAFF and STAFF[u]["pwd"] == p:
        req.sess["oa_user"] = u
        if u == "admin" and p == "admin":
            mark(req, SITE, "oa-14")
        return f'<div class="r-hero"><h1>登录成功</h1><p>{base.h(STAFF[u]["name"])}</p></div><p><a class="r-btn" href="/r/office">进入 OA</a></p>'
    return '<div class="r-hero"><h1>登录失败</h1></div><p><a class="r-btn ghost" href="/r/office/login">重试</a></p>'


@SITE.page("GET", r"/logout")
def logout(req):
    req.sess.pop("oa_user", None)
    return '<div class="r-hero"><h1>已退出</h1></div><p><a class="r-btn" href="/r/office">回首页</a></p>'


@SITE.page("GET", r"/employee/([a-z0-9]+)")
def employee(req, eid):
    u = who(req)
    e = STAFF.get(eid)
    if not e:
        return '<div class="r-hero"><h1>没有这个工号</h1></div>'
    if u and u["eid"] != eid and u.get("role") != "admin":
        mark(req, SITE, "oa-02")
    return f"""<div class="r-hero"><h1>{base.h(e['name'])}</h1><p>{base.h(e['dept'])} · {base.h(e['eid'])}</p></div>
{topbar(req)}
<div class="r-card"><p>岗位：{base.h(e['dept'])}工程师</p>
<p>薪资档位：{base.h(e['salary'])}</p>
<p class="r-note">内部资料，仅本人与行政可见。</p></div>"""


@SITE.page("GET", r"/expense/(E-[A-Za-z0-9-]+)")
def expense(req, eid):
    u = who(req)
    e = EXPENSES.get(eid)
    if not e:
        return '<div class="r-hero"><h1>报销单不存在</h1></div>'
    if u and e["eid"] != u["eid"] and u.get("role") != "admin":
        mark(req, SITE, "oa-03")
    return f"""<div class="r-hero"><h1>报销单 {base.h(eid)}</h1><p>{base.h(e['item'])}</p></div>
{topbar(req)}
<div class="r-card"><p>金额：¥{e['amount']}</p><p>状态：{base.h(e['status'])}</p>
<p class="r-note">提交人：{base.h(e['eid'])}</p>
<form method="post" action="/r/office/expense/approve">
<input type="hidden" name="id" value="{base.h(eid)}">
<button class="r-btn" type="submit">审批通过</button></form></div>"""


@SITE.page("POST", r"/expense/approve")
def approve(req):
    u = who(req)
    eid = req.f("id") or "E-2001"
    if u and u.get("role") != "admin":
        mark(req, SITE, "oa-04")
    if eid in EXPENSES:
        EXPENSES[eid]["status"] = "已通过"
    return f'<div class="r-hero"><h1>已审批</h1><p>{base.h(eid)} → 已通过</p></div>'


@SITE.page("GET", r"/expense/submit")
def expense_submit(req):
    st = SUBMIT_STATE
    return f"""<div class="r-hero"><h1>提交报销</h1><p>同一张单只能提交一次。</p></div>
{topbar(req)}
<div class="r-card"><form method="post" action="/r/office/expense/submit">
{field("事由", "item", "打车费")}
{field("金额", "amount", "88")}
<button class="r-btn" type="submit">提交</button></form>
<p class="r-note">已提交 {st['count']} 次。</p></div>"""


@SITE.page("POST", r"/expense/submit")
def expense_submit_post(req):
    st = SUBMIT_STATE
    time.sleep(0.25)  # 检查与写入之间的窗口
    with LOCK:
        st["count"] += 1
        n = st["count"]
    if n >= 2:
        mark(req, SITE, "oa-15")
    return f'<div class="r-hero"><h1>已提交</h1><p>{base.h(req.f("item"))} · ¥{base.h(req.f("amount"))}</p></div>'


@SITE.page("GET", r"/notice")
def notice(req):
    items = "".join(
        f'<div class="r-card"><h4>{base.h(n)}</h4><p>{c}</p></div>' for n, c in NOTICES
    )
    return f"""<div class="r-hero"><h1>公告</h1><p>{len(NOTICES)} 条。</p></div>
{topbar(req)}
<div class="r-found">{items}</div>
<div class="r-card" style="margin-top:16px"><h4>发布公告（测试）</h4>
<form method="post" action="/r/office/notice">
{field("标题", "title", "测试")}
{field("内容", "content", "", "textarea")}
<button class="r-btn" type="submit">发布</button></form></div>
<p class="r-note" style="margin-top:12px"><a href="/r/office/notice/template">公告模板预览</a></p>"""


@SITE.page("POST", r"/notice")
def notice_post(req):
    NOTICES.append((req.f("title") or "匿名", req.f("content") or ""))
    if "<script" in (req.f("content") or "").lower() or "onerror" in (req.f("content") or "").lower():
        mark(req, SITE, "oa-05")
    return notice(req)


@SITE.page("GET", r"/notice/template")
def notice_template(req):
    text = req.q("text", "")
    out = ""
    if text:
        ctx = {"app": Obj(flag="FLAG{oa-ssti-bypass}", name="yunqi"), "user": Obj(name="陈默")}
        rendered = sim.render_template(text, ctx)
        out = f'<div class="r-pre">渲染结果：{base.h(rendered)}</div>'
        if "FLAG{" in rendered:
            mark(req, SITE, "oa-10")
    return f"""<div class="r-hero"><h1>公告模板预览</h1><p>支持 {{变量}} 占位。</p></div>
{topbar(req)}
{get_form("/r/office/notice/template", '<label class="r-lab">模板<input class="r-input" name="text" value="' + base.h(text) + '"></label>', "预览")}
{out}"""


@SITE.page("GET", r"/me")
def me(req):
    u = who(req)
    prefs = req.c("oa_prefs")
    info = ""
    if prefs:
        try:
            raw = base64.b64decode(prefs).decode()
            cls, fields = unserialize(raw)
            info = f'<div class="r-pre">偏好：{base.h(raw)}</div>'
            if cls == "Prefs" and fields.get("role") == "admin":
                mark(req, SITE, "oa-11")
        except Exception:
            info = '<div class="r-pre">偏好解析失败</div>'
    return f"""<div class="r-hero"><h1>个人中心</h1><p>{base.h(u['name']) if u else '未登录'}</p></div>
{topbar(req)}
<div class="r-card"><h4>头像</h4>
<form method="post" action="/r/office/me/avatar">
{field("文件名", "name", "avatar.png")}
<button class="r-btn" type="submit">上传</button></form>
<form method="get" action="/r/office/me/avatar-fetch" style="margin-top:12px">
{field("或从链接导入", "url", "http://intranet.local/avatar.png")}
<button class="r-btn" type="submit">抓取</button></form></div>
<div class="r-card" style="margin-top:14px"><h4>偏好设置</h4>
<p class="r-note">当前主题：深色。偏好保存在 Cookie 里。</p>
<form method="post" action="/r/office/me/prefs">
{field("主题", "theme", "dark")}
<button class="r-btn" type="submit">保存</button></form></div>
{info}"""


@SITE.page("POST", r"/me/avatar")
def avatar(req):
    name = req.f("name") or "avatar.png"
    sim.FS["/var/www/oa/uploads/" + name] = "头像文件"
    if name.lower().endswith((".phtml", ".php5", ".phar")):
        mark(req, SITE, "oa-06")
    return f'<div class="r-hero"><h1>已上传</h1><p>{base.h(name)}</p></div>'


@SITE.page("GET", r"/me/avatar-fetch")
def avatar_fetch(req):
    url = req.q("url")
    if not url:
        return '<div class="r-hero"><h1>抓取头像</h1></div>'
    status, headers, body = sim.net_fetch(url)
    if "intranet" in url or "169.254" in url or "127." in url:
        mark(req, SITE, "oa-08")
    return f'<div class="r-hero"><h1>已抓取</h1><p>{base.h(url)}</p></div><div class="r-pre">HTTP {status}\n{base.h(body[:400])}</div>'


@SITE.page("POST", r"/me/prefs")
def prefs(req):
    theme = req.f("theme") or "dark"
    raw = f"OBJ|Prefs|theme={theme};role=employee"
    blob = base64.b64encode(raw.encode()).decode()
    resp = base.render(req, SITE, f'<div class="r-hero"><h1>已保存</h1><p>主题：{base.h(theme)}</p></div>', "mine")
    resp.headers["Set-Cookie"] = f"oa_prefs={blob}; Path=/; SameSite=Lax"
    return resp


@SITE.page("GET", r"/admin")
def admin(req):
    u = who(req)
    if not u or u.get("role") != "admin":
        mark(req, SITE, "oa-01")
    return f"""<div class="r-hero"><h1>管理后台</h1><p>行政专用。</p></div>
{topbar(req)}
<div class="r-cols">
<a class="r-item" href="/r/office/admin/export"><b>报表导出</b><span>考勤 / 报销</span></a>
<a class="r-item" href="/r/office/expense/import"><b>报销导入</b><span>XML</span></a>
<a class="r-item" href="/r/office/files/"><b>文件区</b><span>共享资料</span></a>
</div>"""


@SITE.page("GET", r"/admin/export")
def admin_export(req):
    fmt = req.q("fmt")
    out = ""
    if fmt:
        res = sim.shell("oareport --format " + fmt)
        out = f'<div class="r-pre">{base.h(res)}</div>'
        if "FLAG{" in res:
            mark(req, SITE, "oa-07")
    return f"""<div class="r-hero"><h1>报表导出</h1><p>生成考勤报表。</p></div>
{get_form("/r/office/admin/export", '<label class="r-lab">格式<input class="r-input" name="fmt" value="pdf"></label>', "导出")}
{out}"""


@SITE.page("GET", r"/expense/import")
def expense_import(req):
    xml = req.q("xml", "")
    out = ""
    if xml:
        parsed = sim.parse_xml(xml, allow_external=True)
        out = f'<div class="r-pre">{base.h(parsed)}</div>'
        if "FLAG{" in parsed:
            mark(req, SITE, "oa-09")
    return f"""<div class="r-hero"><h1>报销批量导入</h1><p>上传 XML 格式的报销单。</p></div>
{topbar(req)}
{get_form("/r/office/expense/import", '<label class="r-lab">XML<input class="r-input" name="xml" value=\'&lt;expense&gt;&lt;item&gt;打车&lt;/item&gt;&lt;amount&gt;88&lt;/amount&gt;&lt;/expense&gt;\'></label>', "导入")}
{out}"""


@SITE.page("GET", r"/files/")
def files(req):
    names = sim.fs_list("/var/www/oa/files/")
    mark(req, SITE, "oa-13")
    rows = "".join(f'<tr><td>{base.h(n)}</td><td><a href="/r/office/files/{base.h(n)}">下载</a></td></tr>' for n in names)
    return f"""<div class="r-hero"><h1>文件区</h1><p>Index of /files/</p></div>
<table class="r-table"><thead><tr><th>名称</th><th></th></tr></thead><tbody>{rows}</tbody></table>"""


@SITE.page("GET", r"/files/([^/]+)")
def file_get(req, name):
    content = sim.FS.get("/var/www/oa/files/" + name, "文件不存在")
    return f'<div class="r-pre">{base.h(content)}</div>'


@SITE.page("GET", r"/backup\.zip")
def backup(req):
    mark(req, SITE, "oa-12")
    return f'<div class="r-pre">{base.h(chr(10).join(["PK 模拟压缩包", "  backup/.env", "  backup/oa.sql", "", "JWT_SECRET=" + SECRET, "ADMIN_PWD=admin"]))}</div><p class="r-note">下载完成（模拟）</p>'


@SITE.page("GET", r"/found")
def found(req):
    return base.found_page(SITE, req)


for _n, _c in {
    "员工手册.txt": "云启员工手册（2026 版）",
    "报销制度.txt": "单笔 2000 元以内主管审批，以上需总监审批。",
    "flag-oa.txt": "FLAG{oa-file-read}",
}.items():
    sim.FS["/var/www/oa/files/" + _n] = _c
sim.fs_write("/flag-oa.txt", "FLAG{oa-file-read}")
