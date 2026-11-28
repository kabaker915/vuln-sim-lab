"""实训资产二：仁和医院挂号系统（15 处）"""

from __future__ import annotations

import base64
import json

from .. import sim
from ..core import Resp
from . import base
from .base import field, get_form, mark, post_form

SITE = base.site(
    "hospital",
    "仁和医院",
    "RENHE CLINIC",
    "社区医院 · 挂号系统",
    "挂号、查报告、医生工作站、管理后台都在同一个站点里。像普通患者一样先走一遍，再想哪里越了界。",
    "#22d3ee",
    "",
)

SECRET = "RH-SECRET-7d31"

PATIENTS = {
    "zhangwei": {"name": "张伟", "pid": 1, "phone": "136****4412", "idcard": "1301021990****1234", "pwd": "123456"},
    "lina": {"name": "李娜", "pid": 2, "phone": "137****9981", "idcard": "1301021993****5678", "pwd": "lina2026"},
    "wangqiang": {"name": "王强", "pid": 3, "phone": "138****2201", "idcard": "1301021988****9012", "pwd": "wq123456"},
}
DOCTORS = {
    "doctor01": {"name": "陈医生", "dept": "内科", "role": "doctor", "pwd": "123456"},
    "admin": {"name": "院办管理员", "role": "admin", "pwd": "admin888"},
}
REPORTS = {
    "R-1001": {"pid": 1, "item": "血常规", "result": "白细胞 6.2，正常范围", "doctor": "陈医生"},
    "R-1002": {"pid": 2, "item": "肝功能", "result": "ALT 46，轻度升高", "doctor": "陈医生"},
    "R-1003": {"pid": 3, "item": "胸片", "result": "未见明显异常", "doctor": "刘医生"},
}
APPOINTS = {
    "A-3001": {"pid": 1, "dept": "内科", "time": "2026-11-29 09:00", "fee": 20.0},
    "A-3002": {"pid": 2, "dept": "儿科", "time": "2026-11-29 10:30", "fee": 30.0},
}
SMS: dict[str, str] = {}

SITE.finding("hos-01", "医生工作站未登录可打开", "未授权访问", "只在前端隐藏入口，服务端没有角色校验。", "工作站在服务端统一校验角色。")
SITE.finding("hos-02", "报告详情可看他人报告", "水平越权", "按报告号查询，未校验患者归属。", "以会话身份作为查询条件。")
SITE.finding("hos-03", "挂号记录可看他人", "水平越权", "同上，只按 id 查询。", "查询后校验归属。")
SITE.finding("hos-04", "管理后台未授权", "未授权访问", "后台路由无鉴权。", "后台统一鉴权，默认拒绝。")
SITE.finding("hos-05", "后台患者列表明文身份证与手机号", "敏感信息泄露", "列表直接返回完整证件号。", "脱敏展示 + 最小权限。")
SITE.finding("hos-06", "科室搜索存在 SQL 注入", "SQL 注入", "关键词直接拼进查询。", "参数化查询。")
SITE.finding("hos-07", "登录处 SQL 注入可绕过口令", "SQL 注入", "账号口令拼进 WHERE 条件。", "参数化查询。")
SITE.finding("hos-08", "医生账号弱口令", "弱口令", "doctor01 / 123456。", "强口令 + 限速 + MFA。")
SITE.finding("hos-09", "Cookie 里的角色被直接信任", "会话与认证", "服务端从 Cookie 读 role。", "权限只从服务端会话取。")
SITE.finding("hos-10", "分享令牌接受 alg=none", "JWT", "验签时信任 header 里的 alg。", "固定算法白名单，拒绝 none。")
SITE.finding("hos-11", "短信验证码回显在响应里", "业务逻辑", "发送接口把验证码写进返回体。", "验证码只存服务端，不回显。")
SITE.finding("hos-12", "挂号费可提交负数", "业务逻辑", "费用由客户端提交且未校验范围。", "金额服务端计算，范围校验。")
SITE.finding("hos-13", "报告下载可读任意文件", "文件包含", "file 参数直接拼路径。", "白名单映射，规范化路径。")
SITE.finding("hos-14", "登录后跳转可跳站外", "开放重定向", "next 未校验。", "只允许站内相对路径。")
SITE.finding("hos-15", "不存在的报告号泄露堆栈与密钥", "信息泄露", "异常直接回显。", "统一错误页 + 关闭调试。")


def who(req):
    u = req.sess.get("hos_user")
    if not u:
        return None
    data = dict(PATIENTS.get(u) or DOCTORS.get(u) or {})
    if not data:
        return None
    data["username"] = u
    role = req.c("hos_role")
    if role:
        data["role"] = role
        data["role_from_cookie"] = True
    return data


def topbar(req):
    u = who(req)
    if not u:
        return '<p class="r-note">未登录 · <a href="/r/hospital/login">登录</a> · <a href="/r/hospital/register">挂号</a></p>'
    return f'<p class="r-note">当前身份：{base.h(u["name"])}（{base.h(u.get("role","patient"))}） · <a href="/r/hospital/logout">退出</a></p>'


@SITE.page("GET", r"/")
def home(req):
    return f"""<div class="r-hero"><h1>仁和医院 · 挂号系统</h1>
<p>社区医院，三个科室，五个医生。挂号、查报告、医生工作站都在这里。</p></div>
{topbar(req)}
<div class="r-cols">
  <a class="r-item" href="/r/hospital/register"><b>预约挂号</b><span>内科 / 儿科 / 外科</span></a>
  <a class="r-item" href="/r/hospital/records"><b>我的报告</b><span>血常规、肝功能</span></a>
  <a class="r-item" href="/r/hospital/doctor"><b>医生工作站</b><span>仅医生可见</span></a>
  <a class="r-item" href="/r/hospital/admin"><b>管理后台</b><span>院办</span></a>
</div>
<p style="margin-top:16px"><a class="r-btn ghost" href="/r/hospital/list">科室与医生</a></p>"""


@SITE.page("GET", r"/list")
def clinics(req):
    q = req.q("q", "")
    out = ""
    rows = []
    if q:
        try:
            rows = sim.sql(f"SELECT name, dept, title FROM doctors WHERE name LIKE '%{q}%'")
        except Exception as e:
            out = f'<div class="r-pre">SQL 错误：{e}</div>'
            if "'" in q:
                mark(req, SITE, "hos-06")
    else:
        rows = [("陈医生", "内科", "主治医师"), ("刘医生", "外科", "副主任医师"), ("周医生", "儿科", "主治医师")]
    body = "".join(f"<tr><td>{base.h(r[0])}</td><td>{base.h(r[1])}</td><td>{base.h(r[2])}</td></tr>" for r in rows)
    return f"""<div class="r-hero"><h1>科室与医生</h1><p>搜索医生姓名。</p></div>
{topbar(req)}
{get_form("/r/hospital/list", '<label class="r-lab">搜索<input class="r-input" name="q" value="' + base.h(q) + '"></label>')}
{out}
<table class="r-table"><thead><tr><th>医生</th><th>科室</th><th>职称</th></tr></thead><tbody>{body or '<tr><td colspan=3>没有结果</td></tr>'}</tbody></table>"""


@SITE.page("GET", r"/login")
def login_get(req):
    nxt = req.q("next", "/r/hospital/records")
    if nxt.startswith("http") and "seclab" not in nxt:
        mark(req, SITE, "hos-14")
    return f"""<div class="r-hero"><h1>登录</h1><p>患者用手机号，医生用工号。</p></div>
{topbar(req)}
<div class="r-card"><form method="post" action="/r/hospital/login">
{field("账号", "u", "zhangwei")}
{field("口令", "p", "")}
<input type="hidden" name="next" value="{base.h(nxt)}">
<button class="r-btn" type="submit">登录</button></form></div>"""


@SITE.page("POST", r"/login")
def login_post(req):
    u, p = req.f("u"), req.f("p")
    nxt = req.f("next") or "/r/hospital/records"
    if nxt.startswith("http") and "seclab" not in nxt:
        mark(req, SITE, "hos-14")
    try:
        rows = sim.sql(f"SELECT username FROM accounts WHERE username='{u}' AND pwd='{p}'")
    except Exception:
        rows = []
    if rows:
        req.sess["hos_user"] = rows[0][0]
        if "'" in u or "'" in p or "--" in u:
            mark(req, SITE, "hos-07")
        if u == "doctor01" and p == "123456":
            mark(req, SITE, "hos-08")
        return f'<div class="r-hero"><h1>登录成功</h1></div><p><a class="r-btn" href="{base.h(nxt)}">继续</a></p>'
    if "'" in u or "'" in p:
        mark(req, SITE, "hos-07")
    return '<div class="r-hero"><h1>登录失败</h1><p>账号或口令不正确。</p></div><p><a class="r-btn ghost" href="/r/hospital/login">重试</a></p>'


@SITE.page("GET", r"/logout")
def logout(req):
    req.sess.pop("hos_user", None)
    return '<div class="r-hero"><h1>已退出</h1></div><p><a class="r-btn" href="/r/hospital">回首页</a></p>'


@SITE.page("GET", r"/records")
def records(req):
    u = who(req)
    if not u:
        return '<div class="r-hero"><h1>请先登录</h1></div><p><a class="r-btn" href="/r/hospital/login">登录</a></p>'
    pid = u.get("pid")
    reps = "".join(
        f'<tr><td>{k}</td><td>{v["item"]}</td><td>{v["doctor"]}</td>'
        f'<td><a href="/r/hospital/report/{k}">查看</a></td></tr>'
        for k, v in REPORTS.items()
        if v["pid"] == pid
    )
    apps = "".join(
        f'<tr><td>{k}</td><td>{v["dept"]}</td><td>{v["time"]}</td><td>¥{v["fee"]}</td>'
        f'<td><a href="/r/hospital/appointment/{k}">详情</a></td></tr>'
        for k, v in APPOINTS.items()
        if v["pid"] == pid
    )
    return f"""<div class="r-hero"><h1>我的就诊</h1><p>只显示属于你的记录。</p></div>
{topbar(req)}
<h3>检查报告</h3>
<table class="r-table"><thead><tr><th>报告号</th><th>项目</th><th>医生</th><th></th></tr></thead><tbody>{reps or '<tr><td colspan=4>暂无</td></tr>'}</tbody></table>
<h3 style="margin-top:18px">挂号记录</h3>
<table class="r-table"><thead><tr><th>挂号号</th><th>科室</th><th>时间</th><th>费用</th><th></th></tr></thead><tbody>{apps or '<tr><td colspan=5>暂无</td></tr>'}</tbody></table>"""


@SITE.page("GET", r"/report/([A-Za-z0-9-]+)")
def report(req, rid):
    u = who(req)
    r = REPORTS.get(rid)
    if not r:
        if rid.startswith("R-"):
            mark(req, SITE, "hos-15")
            return f"""<div class="r-pre">Traceback (most recent call last):
  File "/srv/hospital/report.py", line 31, in get
    row = db.one("SELECT * FROM reports WHERE no='%s'" % rid)
KeyError: '{rid}'
SECRET_KEY={SECRET}
DB_DSN=mysql://clinic:Cl1nic%402026@10.0.3.7:3306/clinic</div>"""
        return '<div class="r-hero"><h1>报告不存在</h1></div>'
    if u and u.get("pid") and r["pid"] != u["pid"] and u.get("role") not in ("doctor", "admin"):
        mark(req, SITE, "hos-02")
    return f"""<div class="r-hero"><h1>报告 {base.h(rid)}</h1><p>{base.h(r['item'])}</p></div>
{topbar(req)}
<div class="r-card"><p>结果：{base.h(r['result'])}</p><p class="r-note">报告人 pid：{r['pid']} · 医生：{base.h(r['doctor'])}</p>
<p><a href="/r/hospital/download?file=reports/{base.h(rid)}.pdf">下载 PDF</a></p></div>"""


@SITE.page("GET", r"/appointment/([A-Za-z0-9-]+)")
def appointment(req, aid):
    u = who(req)
    a = APPOINTS.get(aid)
    if not a:
        return '<div class="r-hero"><h1>挂号记录不存在</h1></div>'
    if u and u.get("pid") and a["pid"] != u["pid"]:
        mark(req, SITE, "hos-03")
    return f"""<div class="r-hero"><h1>挂号 {base.h(aid)}</h1><p>{base.h(a['dept'])} · {base.h(a['time'])}</p></div>
{topbar(req)}
<div class="r-card"><p>费用：¥{a['fee']}</p><p class="r-note">患者 pid：{a['pid']}</p></div>"""


@SITE.page("GET", r"/doctor")
def doctor(req):
    u = who(req)
    if not u or u.get("role") != "doctor":
        mark(req, SITE, "hos-01")
    rows = "".join(
        f'<tr><td>{k}</td><td>{base.h(v["item"])}</td><td>{base.h(v["result"])}</td></tr>'
        for k, v in REPORTS.items()
    )
    return f"""<div class="r-hero"><h1>医生工作站</h1><p>今日待看报告。</p></div>
{topbar(req)}
<table class="r-table"><thead><tr><th>报告号</th><th>项目</th><th>结果</th></tr></thead><tbody>{rows}</tbody></table>"""


@SITE.page("GET", r"/admin")
def admin(req):
    u = who(req)
    if not u or u.get("role") != "admin":
        mark(req, SITE, "hos-04")
    return f"""<div class="r-hero"><h1>管理后台</h1><p>院办专用。</p></div>
{topbar(req)}
<div class="r-cols">
<a class="r-item" href="/r/hospital/admin/patients"><b>患者档案</b><span>全部患者</span></a>
<a class="r-item" href="/r/hospital/list"><b>医生排班</b><span>本周</span></a>
</div>"""


@SITE.page("GET", r"/admin/patients")
def admin_patients(req):
    mark(req, SITE, "hos-05")
    rows = "".join(
        f'<tr><td>{v["pid"]}</td><td>{base.h(v["name"])}</td><td>{v["phone"]}</td><td>{v["idcard"]}</td></tr>'
        for v in PATIENTS.values()
    )
    return f"""<div class="r-hero"><h1>患者档案</h1><p>共 {len(PATIENTS)} 人。</p></div>
<table class="r-table"><thead><tr><th>pid</th><th>姓名</th><th>手机号</th><th>身份证</th></tr></thead><tbody>{rows}</tbody></table>"""


@SITE.page("GET", r"/register")
def register(req):
    return f"""<div class="r-hero"><h1>预约挂号</h1><p>选择科室，填写费用。</p></div>
{topbar(req)}
<div class="r-card"><form method="post" action="/r/hospital/register">
{field("姓名", "name", "张伟")}
{field("科室", "dept", "内科")}
{field("挂号费", "fee", "20")}
<button class="r-btn" type="submit">提交挂号</button></form>
<p class="r-note">费用由前端携带，方便对账。</p></div>"""


@SITE.page("POST", r"/register")
def register_post(req):
    try:
        fee = float(req.f("fee") or 0)
    except ValueError:
        fee = 0
    if fee < 0:
        mark(req, SITE, "hos-12")
    if req.f("name"):
        SMS[req.f("name")] = "123456"
    return f"""<div class="r-hero"><h1>挂号成功</h1><p>{base.h(req.f('name'))} · {base.h(req.f('dept'))} · ¥{fee}</p></div>
<p class="r-note">凭挂号号到一楼取号。</p>"""


@SITE.page("GET", r"/sms")
def sms(req):
    phone = req.q("phone", "13800000000")
    code = "864213"
    SMS[phone] = code
    mark(req, SITE, "hos-11")
    return f'<div class="r-pre">已发送至 {base.h(phone)}\n验证码：{code}\n有效期 5 分钟。</div>'


@SITE.page("GET", r"/download")
def download(req):
    f = req.q("file", "reports/R-1001.pdf")
    try:
        content = sim.fs_read("/var/www/hospital/" + f)
    except FileNotFoundError:
        content = "文件不存在"
    if "FLAG{" in content:
        mark(req, SITE, "hos-13")
    return f'<div class="r-pre">{base.h(content)}</div>'


@SITE.page("GET", r"/share")
def share(req):
    token = req.q("token", "")
    ok, header, payload = sim.jwt_decode(token, SECRET, allow_none=True) if token else (False, {}, {})
    if ok and header.get("alg") == "none" and payload.get("rid"):
        mark(req, SITE, "hos-10")
    body = ""
    if ok and payload.get("rid"):
        r = REPORTS.get(payload["rid"], {})
        body = f'<div class="r-card"><p>分享报告 {base.h(str(payload["rid"]))}</p><p>{base.h(str(r.get("result","")))}</p></div>'
    return f"""<div class="r-hero"><h1>报告分享</h1><p>给家属看的临时链接。</p></div>
{topbar(req)}
{get_form("/r/hospital/share", '<label class="r-lab">分享 token<input class="r-input" name="token" value="' + base.h(token) + '"></label>', "打开")}
{body}"""


@SITE.page("GET", r"/found")
def found(req):
    return base.found_page(SITE, req)


@SITE.page("GET", r"/me")
def me(req):
    u = who(req)
    if u and u.get("role_from_cookie") and u.get("role") == "admin":
        mark(req, SITE, "hos-09")
    return f"""<div class="r-hero"><h1>我的</h1><p>{base.h(u['name']) if u else '未登录'}</p></div>
{topbar(req)}"""


try:
    sim.sql("CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY, pwd TEXT, role TEXT)")
    sim.sql("CREATE TABLE IF NOT EXISTS doctors(name TEXT, dept TEXT, title TEXT)")
    if not sim.sql("SELECT name FROM doctors LIMIT 1"):
        for name, dept, title in [("陈医生", "内科", "主治医师"), ("刘医生", "外科", "副主任医师"), ("周医生", "儿科", "主治医师")]:
            sim.sql(f"INSERT INTO doctors VALUES ('{name}','{dept}','{title}')")
    sim.sql("DELETE FROM accounts")
    for u, v in list(PATIENTS.items()) + list(DOCTORS.items()):
        sim.sql(f"INSERT INTO accounts VALUES ('{u}','{v['pwd']}','{v.get('role','patient')}')")
except Exception:
    pass

sim.FS["/var/www/hospital/about"] = "仁和社区医院，成立于 2008 年，服务周边三个小区。"
sim.FS["/var/www/hospital/reports/R-1001.pdf"] = "血常规报告（模拟 PDF 内容）"
sim.fs_write("/flag-hospital.txt", "FLAG{hospital-file-read}")
