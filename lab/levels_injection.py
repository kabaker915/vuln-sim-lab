"""注入类：SQL（5）· 命令注入（3）· SSTI（3）"""

from __future__ import annotations

import html

from . import sim
from .core import LEVELS, Resp, card, form, h, level, pre, route, table


def flag_of(lid: str) -> str:
    return LEVELS[lid].flag


def looks_like_sql_error(text: str) -> bool:
    return "SQL 错误" in text


# ==================================================================== SQL


@level(
    "SQL",
    "sql-1",
    "SQL 注入 · 登录绕过",
    "青禾商城后台。登录语句是把用户名和口令直接拼进 SQL 的："
    "SELECT id,name,role FROM users WHERE name='你' AND pwd='你' LIMIT 1",
    "不输正确密码，以 admin 身份登录。",
    "闭合单引号，再用行注释把后面的密码条件废掉。注释符后面要跟一个空格。",
)
def sql1(req):
    out = ""
    won = False
    if req.method == "POST" or req.f("u"):
        u, p = req.f("u"), req.f("p")
        query = f"SELECT id,name,role FROM users WHERE name='{u}' AND pwd='{p}' LIMIT 1"
        try:
            rows = sim.sql(query)
        except Exception as e:  # 数据库原始报错也是信号
            rows = []
            out = pre(f"SQL 错误: {e}")
        if rows:
            uid, name, role = rows[0]
            out += table(["id", "name", "role"], [(uid, name, role)])
            if role == "admin":
                won = True
    body = card(
        "后台登录",
        form("/lab/sql-1", [("用户名", "u", "lin.xiaoyu"), ("口令", "p", "123456")], submit="登录"),
    )
    return {"body": body, "out": out, "won": won}


@level(
    "SQL",
    "sql-2",
    "SQL 注入 · 数字型 UNION",
    "商品详情页按 id 查商品：SELECT title,price FROM products WHERE id=你填的值。"
    "查询结果直接渲染成表格。",
    "读出 secrets 表里 name='sql-2' 的值。",
    "数字型不需要闭合引号。先猜列数（这里 2 列），再用 UNION SELECT。",
)
def sql2(req):
    sim.put_secret("sql-2", flag_of("sql-2"))
    out = ""
    won = False
    if req.f("id") or req.q("id"):
        ident = req.f("id") or req.q("id")
        query = f"SELECT title,price FROM products WHERE id={ident}"
        try:
            rows = sim.sql(query)
            out = table(["title", "price"], rows)
            if any(flag_of("sql-2") in str(c) for r in rows for c in r):
                won = True
        except Exception as e:
            out = pre(f"SQL 错误: {e}")
    body = card("商品详情", form("/lab/sql-2", [("商品 id", "id", "1001")], submit="查询"))
    return {"body": body, "out": out, "won": won}


@level(
    "SQL",
    "sql-3",
    "SQL 注入 · LIKE 模糊查询",
    "商品搜索：SELECT id,title FROM products WHERE title LIKE '%关键词%'。",
    "读出 secrets 表里 name='sql-3' 的值。",
    "先闭合 % 和单引号，让 WHERE 结束；再 UNION 出你要的列。列数还是 2。",
)
def sql3(req):
    sim.put_secret("sql-3", flag_of("sql-3"))
    out = ""
    won = False
    kw = req.f("kw") or req.q("kw")
    if kw:
        query = f"SELECT id,title FROM products WHERE title LIKE '%{kw}%'"
        try:
            rows = sim.sql(query)
            out = table(["id", "title"], rows)
            if any(flag_of("sql-3") in str(c) for r in rows for c in r):
                won = True
        except Exception as e:
            out = pre(f"SQL 错误: {e}")
    body = card("搜索", form("/lab/sql-3", [("关键词", "kw", "杯子")], submit="搜索"))
    return {"body": body, "out": out, "won": won}


@level(
    "SQL",
    "sql-4",
    "SQL 注入 · 回显藏在注释里",
    "同一个商品接口，这次返回的表格被塞进了页面底部一段 HTML 注释里，页面上看不见。"
    "另外服务端把用户输入里的小写 union 过滤掉了。",
    "读出 secrets 表里 name='sql-4' 的值。",
    "用浏览器查看页面源代码。过滤区分大小写——换大写试试。",
)
def sql4(req):
    sim.put_secret("sql-4", flag_of("sql-4"))
    out = ""
    won = False
    ident = req.f("id") or req.q("id")
    if ident:
        cleaned = ident.replace("union", "")
        query = f"SELECT title,price FROM products WHERE id={cleaned}"
        try:
            rows = sim.sql(query)
            text = " | ".join(f"{r[0]}:{r[1]}" for r in rows)
            if any(flag_of("sql-4") in str(c) for r in rows for c in r):
                won = True
            out = f"<!-- 调试信息：{h(text)} -->" + pre("（表格已输出，但你看不到——去查看源代码）")
        except Exception as e:
            out = pre(f"SQL 错误: {e}")
    body = card("商品详情（无回显）", form("/lab/sql-4", [("商品 id", "id", "1001")], submit="查询"))
    return {"body": body, "out": out, "won": won}


@level(
    "SQL",
    "sql-5",
    "SQL 注入 · 二次注入",
    "注册时昵称被安全地存进数据库（做过转义）。"
    "个人中心会用这个昵称去查角色：SELECT role FROM users WHERE name='昵称'。",
    "读出 secrets 表里 name='sql-5' 的值。",
    "存的时候安全，不代表用的时候安全。注册一个带 payload 的昵称，然后打开个人中心。",
)
def sql5(req):
    sim.put_secret("sql-5", flag_of("sql-5"))
    out = ""
    won = False
    if req.f("nick"):
        req.sess["nick"] = req.f("nick")
        out = pre(f"注册成功，昵称已保存：{req.f('nick')}")
    nick = req.sess.get("nick")
    if nick:
        query = f"SELECT role FROM users WHERE name='{nick}'"
        try:
            rows = sim.sql(query)
            out += pre(f"个人中心查询：{query}") + table(["role"], rows)
            if any(flag_of("sql-5") in str(c) for r in rows for c in r):
                won = True
        except Exception as e:
            out += pre(f"SQL 错误: {e}")
    body = card(
        "注册 / 个人中心",
        form("/lab/sql-5", [("昵称", "nick", "")], submit="保存昵称")
        + '<p class="muted">保存后刷新本页，会以该昵称查询一次角色。</p>',
    )
    return {"body": body, "out": out, "won": won}


# ==================================================================== CMD


@level(
    "CMD",
    "cmd-1",
    "命令注入 · 直接拼接",
    "网络诊断工具，后端执行：ping -c 1 你填的地址。输出原样返回。",
    "读出 /flag-cmd-1.txt。",
    "命令分隔符：分号、&&、管道。先让 ping 结束，再执行你的命令。",
)
def cmd1(req):
    sim.fs_write("/flag-cmd-1.txt", flag_of("cmd-1"))
    host = req.f("host") or req.q("host")
    out = ""
    if host:
        out = pre(sim.shell(f"ping -c 1 {host}") or "（无输出）")
    won = flag_of("cmd-1") in (out or "")
    body = card("网络诊断", form("/lab/cmd-1", [("主机", "host", "127.0.0.1")], submit="检测"))
    return {"body": body, "out": out, "won": won}


@level(
    "CMD",
    "cmd-2",
    "命令注入 · 过滤空格",
    "同一个诊断工具，这次服务端把输入里的空格全部删掉了。",
    "读出 /flag-cmd-2.txt。",
    "shell 里可用 ${IFS} 代替空格。分隔符本身不含空格。",
)
def cmd2(req):
    sim.fs_write("/flag-cmd-2.txt", flag_of("cmd-2"))
    host = req.f("host") or req.q("host")
    out = ""
    if host:
        cleaned = host.replace(" ", "")
        out = pre(sim.shell(f"ping -c 1 {cleaned}") or "（无输出）")
    won = flag_of("cmd-2") in (out or "")
    body = card("网络诊断（过滤空格）", form("/lab/cmd-2", [("主机", "host", "127.0.0.1")], submit="检测"))
    return {"body": body, "out": out, "won": won}


@level(
    "CMD",
    "cmd-3",
    "命令注入 · 无回显",
    "诊断工具还在，但这次只返回“检测完成”，命令输出被丢掉了。",
    "把 /flag-cmd-3.txt 的内容写到 /var/www/html/out-cmd-3.txt，然后访问 /static/out-cmd-3.txt。",
    "命令照样执行，只是你看不到。用重定向把结果写到 Web 目录，再从浏览器取。",
)
def cmd3(req):
    sim.fs_write("/flag-cmd-3.txt", flag_of("cmd-3"))
    sim.fs_write("/var/www/html/out-cmd-3.txt", "")
    host = req.f("host") or req.q("host")
    won = False
    if host:
        sim.shell(f"ping -c 1 {host}")
        won = flag_of("cmd-3") in sim.FS.get("/var/www/html/out-cmd-3.txt", "")
    body = card("网络诊断（无回显）", form("/lab/cmd-3", [("主机", "host", "127.0.0.1")], submit="检测"))
    body += card(
        "取结果",
        '<p class="muted">如果已经写进 Web 目录：</p>'
        '<p><a href="/static/out-cmd-3.txt">/static/out-cmd-3.txt</a></p>',
    )
    return {"body": body, "won": won}


route("GET", r"/static/out-cmd-3\.txt", lambda req: Resp(200, sim.fs_read("/var/www/html/out-cmd-3.txt"), ctype="text/plain; charset=utf-8"))


# ==================================================================== SSTI


def _ssti_ctx(extra=None):
    ctx = {
        "user": sim.Obj(name="lin.xiaoyu", role="member"),
        "order": sim.Obj(no="INV-1001", user=sim.Obj(profile=sim.Obj(note="普通会员"))),
    }
    if extra:
        ctx.update(extra)
    return ctx


@level(
    "SSTI",
    "ssti-1",
    "服务端模板注入 · 算术探针",
    "发货通知的文案支持“模板变量”，后端把用户输入直接交给模板引擎渲染。",
    "让页面把 7*7 算成 49，证明输入被当成表达式执行了。",
    "模板标记是 {{ }}。先打一个纯算术表达式。",
)
def ssti1(req):
    text = req.f("text") or ""
    out = ""
    won = False
    if text:
        rendered = sim.render_template(text, _ssti_ctx())
        out = pre(f"渲染结果：{rendered}")
        won = "49" in rendered
    body = card("通知文案", form("/lab/ssti-1", [("文案", "text", "您好，您的订单已发货。")], submit="生成"))
    return {"body": body, "out": out, "won": won}


@level(
    "SSTI",
    "ssti-2",
    "服务端模板注入 · 关键字过滤",
    "同一个模板引擎。这次上下文里挂了一个 app 对象，flag 是它的属性；"
    "服务端把输入里的 flag 四个字母过滤掉了。",
    "读出 app.flag。",
    "字符串可以用 + 拼起来。过滤器只认字面量 flag。",
)
def ssti2(req):
    app = sim.Obj(flag=flag_of("ssti-2"), name="seclab")
    text = req.f("text") or ""
    out = ""
    won = False
    if text:
        cleaned = text.replace("flag", "")
        rendered = sim.render_template(cleaned, _ssti_ctx({"app": app}))
        out = pre(f"渲染结果：{rendered}")
        won = flag_of("ssti-2") in rendered
    body = card("通知文案（过滤 flag）", form("/lab/ssti-2", [("文案", "text", "{{7*7}}")], submit="生成"))
    return {"body": body, "out": out, "won": won}


@level(
    "SSTI",
    "ssti-3",
    "服务端模板注入 · 链式访问",
    "模板上下文是一个对象树：order → user → profile → note。flag 藏在最里层的 note 里。",
    "把 note 的值渲染出来。",
    "点号可以一层层取属性。{{order.user.profile.note}}",
)
def ssti3(req):
    ctx = _ssti_ctx()
    ctx["order"].user.profile.note = flag_of("ssti-3")
    text = req.f("text") or ""
    out = ""
    won = False
    if text:
        rendered = sim.render_template(text, ctx)
        out = pre(f"渲染结果：{rendered}")
        won = flag_of("ssti-3") in rendered
    body = card("订单通知", form("/lab/ssti-3", [("文案", "text", "{{order.no}}")], submit="生成"))
    return {"body": body, "out": out, "won": won}
