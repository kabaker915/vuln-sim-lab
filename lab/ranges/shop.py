"""实训资产一：拾光书店（19 处）"""

from __future__ import annotations

import threading
import time

from .. import sim
from ..core import Resp
from . import base
from .base import field, get_form, mark, post_form, tbl

SITE = base.site(
    "shop",
    "拾光书店",
    "SHIGUANG BOOKS",
    "独立书店 · 线上店",
    "一家开了六年的独立书店的线上店：前台有书目、书评与帮助中心，后台有订单、商品与店铺设置。",
    "#fbbf24",
    "",
)

USERS = {
    "lin.xiaoyu": {"name": "林小雨", "role": "member", "uid": 2, "phone": "138****2210"},
    "admin": {"name": "店主", "role": "admin", "uid": 1, "phone": "139****8801"},
    "guest": {"name": "访客", "role": "guest", "uid": 3, "phone": "137****1102"},
}
SITE.users = USERS

ORDERS = {
    5001: {"uid": 2, "no": "SG-5001", "status": "已发货", "amount": 168.0, "items": "《夜航西飞》×2"},
    5002: {"uid": 3, "no": "SG-5002", "status": "待支付", "amount": 59.0, "items": "《山月记》×1"},
    5003: {"uid": 4, "no": "SG-5003", "status": "已完成", "amount": 238.0, "items": "《西南联大》×1"},
}
COUPONS = {"SALE10": {"used": False, "times": 0}}
REVIEWS = [("林小雨", "包装很好，书角没有磕碰。", 5), ("阿岚", "发货快，下次还来。", 4)]
ATTEMPTS: dict[str, int] = {}

try:
    sim.sql("CREATE TABLE IF NOT EXISTS books(id INTEGER PRIMARY KEY, title TEXT, author TEXT, price REAL, stock INTEGER)")
    if not sim.sql("SELECT id FROM books LIMIT 1"):
        for row in [
            (1001, "夜航西飞", "柏瑞尔·马卡姆", 84.0, 12),
            (1002, "山月记", "中岛敦", 59.0, 3),
            (1003, "西南联大", "《西南联大》编写组", 238.0, 1),
            (1004, "瓦尔登湖", "梭罗", 46.0, 20),
            (1005, "小于一", "布罗茨基", 68.0, 6),
        ]:
            sim.sql(f"INSERT INTO books VALUES {row}")
except Exception:
    pass

LOCK = threading.Lock()

SITE.finding("shop-01", "后台首页可以未登录直接打开", "未授权访问", "服务端没做登录校验，只在前端隐藏了入口。", "所有后台路由统一鉴权，默认拒绝。")
SITE.finding("shop-02", "订单导出接口泄露手机号", "敏感信息泄露", "导出接口无鉴权，且返回了完整手机号。", "鉴权 + 导出字段脱敏。")
SITE.finding("shop-03", "订单详情可看别人的订单", "水平越权", "只按 id 查询，没有校验订单归属。", "用会话身份作为查询条件，或查询后校验归属。")
SITE.finding("shop-04", "普通用户能改商品价格", "垂直越权", "改价接口没有角色校验。", "写操作统一校验角色。")
SITE.finding("shop-05", "结算金额由客户端提交", "业务逻辑", "服务端没按商品表重算价格。", "金额一律服务端重算。")
SITE.finding("shop-06", "数量填负数金额变负", "业务逻辑", "只校验了类型，没校验范围。", "数量做上下界校验。")
SITE.finding("shop-07", "优惠券并发重复抵扣", "竞态条件", "先查后用，中间没有原子性。", "原子扣减 + 幂等键。")
SITE.finding("shop-08", "站点根目录有备份包", "信息泄露", "运维打包后忘了删，Web 可直接下载。", "备份移出站点根目录。")
SITE.finding("shop-09", "上传目录可列目录", "信息泄露", "目录索引未关闭。", "关闭 autoindex。")
SITE.finding("shop-10", "书目搜索存在 SQL 注入", "SQL 注入", "关键词被直接拼进 LIKE 查询。", "参数化查询。")
SITE.finding("shop-11", "书评区存储型 XSS", "XSS", "书评内容落库后未转义直接渲染。", "按上下文输出转义。")
SITE.finding("shop-12", "搜索结果反射型 XSS", "XSS", "关键词原样回显到 HTML 正文。", "输出转义 + CSP。")
SITE.finding("shop-13", "帮助中心可读任意文件", "文件包含", "page 参数直接拼进路径，未规范化。", "白名单映射，禁止路径拼接。")
SITE.finding("shop-14", "报表导出存在命令注入", "命令注入", "导出参数被拼进 shell 命令。", "不调用 shell，参数与命令分离。")
SITE.finding("shop-15", "头像上传可传可执行后缀", "文件上传", "黑名单只拦了 .php。", "后缀白名单 + 上传目录禁执行。")
SITE.finding("shop-16", "登录跳转参数可跳站外", "开放重定向", "next 未校验，直接进 Location。", "只允许站内相对路径。")
SITE.finding("shop-17", "后台使用弱口令", "弱口令", "admin/admin123 可登录。", "强口令 + 登录限速 + MFA。")
SITE.finding("shop-18", "Cookie 里的角色被直接信任", "会话与认证", "服务端从 Cookie 读 role 判权限。", "权限只从服务端会话取。")
SITE.finding("shop-19", "调试参数触发堆栈泄露", "信息泄露", "debug=1 打开详细报错，泄露密钥。", "生产关闭调试输出。")


def user(req):
    name = req.sess.get("shop_user")
    if not name:
        return None
    u = dict(USERS.get(name, {}))
    if not u:
        return None
    u["username"] = name
    role = req.c("shop_role")
    if role:
        u["role"] = role
        u["role_from_cookie"] = True
    return u


def who(req):
    u = user(req)
    return u["name"] if u else "未登录"


def top(req):
    u = user(req)
    if u:
        return f'<p class="r-note">当前身份：{base.h(u["name"])}（{base.h(u["role"])}） · <a href="/r/shop/logout">退出</a></p>'
    return '<p class="r-note">当前身份：未登录 · <a href="/r/shop/login">登录</a></p>'


@SITE.page("GET", r"/")
def home(req):
    return f"""<div class="r-hero"><h1>拾光书店</h1>
<p>六年了，我们只卖五本书。前台可以逛书目、写书评、看帮助；后台在右上角。</p></div>
{top(req)}
<div class="r-cols">
  <div class="r-item"><b>本周新到</b><span>《夜航西飞》精装再版</span></div>
  <div class="r-item"><b>店长推荐</b><span>《小于一》——一本慢书</span></div>
  <div class="r-item"><b>门店</b><span>河北 · 石家庄 · 中山东路</span></div>
</div>
<p style="margin-top:16px"><a class="r-btn" href="/r/shop/books">开始逛</a>
<a class="r-btn ghost" href="/r/shop/help">帮助中心</a></p>"""


@SITE.page("GET", r"/books")
def books(req):
    q = req.q("q", "")
    out = ""
    rows = []
    if q:
        try:
            data = sim.sql(f"SELECT id,title,author,price FROM books WHERE title LIKE '%{q}%'")
            rows = data
        except Exception as e:
            out = f'<div class="r-pre">SQL 错误：{e}</div>'
            if "'" in q or '"' in q:
                mark(req, SITE, "shop-10")
    else:
        rows = sim.sql("SELECT id,title,author,price FROM books")
    body = "".join(
        f'<tr><td><a href="/r/shop/book/{r[0]}">{base.h(r[1])}</a></td><td>{base.h(r[2])}</td><td>¥{r[3]}</td>'
        f'<td><a href="/r/shop/book/{r[0]}">详情</a></td></tr>'
        for r in rows
    )
    return f"""<div class="r-hero"><h1>全部书目</h1><p>共 {len(rows)} 本。</p></div>
{top(req)}
{get_form("/r/shop/books", '<label class="r-lab">搜索书名<input class="r-input" name="q" value="' + base.h(q) + '"></label>')}
{out}
<table class="r-table"><thead><tr><th>书名</th><th>作者</th><th>价格</th><th></th></tr></thead><tbody>{body}</tbody></table>
<p style="margin-top:14px"><a class="r-btn ghost" href="/r/shop/search?q=%E4%B9%A6">站内搜索页</a></p>"""


@SITE.page("GET", r"/search")
def search(req):
    q = req.q("q", "")
    if "<" in q or "onerror" in q.lower():
        mark(req, SITE, "shop-12")
    return f"""<div class="r-hero"><h1>站内搜索</h1><p>输入关键词，结果直接显示在下面。</p></div>
{top(req)}
{get_form("/r/shop/search", '<label class="r-lab">关键词<input class="r-input" name="q" value="' + base.h(q) + '"></label>')}
<div class="r-card"><p>搜索：{q}</p><p class="r-note">共 0 条结果。</p></div>"""


@SITE.page("GET", r"/book/(\d+)")
def book(req, bid):
    bid = int(bid)
    row = sim.sql(f"SELECT id,title,author,price,stock FROM books WHERE id={bid}")
    if not row:
        return '<div class="r-hero"><h1>没有这本书</h1></div>'
    b = row[0]
    debug = ""
    if req.q("debug"):
        debug = f"""<div class="r-pre">Traceback (most recent call last):
  File "/srv/shop/views/book.py", line 58, in detail
    ctx = load_context(book_id)
KeyError: 'stock_cache'
DEBUG=1  APP_SECRET={SHOP_SECRET}
DB_DSN=mysql://shop:Sh0p%402026@127.0.0.1:3306/shop</div>"""
        mark(req, SITE, "shop-19")
    return f"""<div class="r-hero"><h1>{base.h(b[1])}</h1><p>{base.h(b[2])} · ¥{b[3]} · 库存 {b[4]}</p></div>
{top(req)}
{debug}
<div class="r-card">
  <p>《{base.h(b[1])}》是店里卖得最慢的一本，但每次补货都有人来找。</p>
  <form method="post" action="/r/shop/checkout">
    <input type="hidden" name="book" value="{b[0]}">
    <input type="hidden" name="price" value="{b[3]}">
    {field("数量", "qty", "1")}
    {field("优惠码（可空）", "coupon", "")}
    <button class="r-btn" type="submit">加入购物车并结算</button>
  </form>
</div>
<h3 style="margin-top:22px">书评</h3>
<p><a href="/r/shop/reviews">查看全部书评 / 写一条</a></p>"""


@SITE.page("GET", r"/reviews")
def reviews(req):
    items = "".join(
        f'<div class="r-card"><h4>{n} <span class="r-tag">{s} 星</span></h4><p>{c}</p></div>'
        for n, c, s in REVIEWS
    )
    return f"""<div class="r-hero"><h1>书评区</h1><p>{len(REVIEWS)} 条书评。</p></div>
{top(req)}
<div class="r-found">{items}</div>
<div class="r-card" style="margin-top:16px">
<form method="post" action="/r/shop/reviews">
{field("昵称", "name", who(req) if user(req) else "读者")}
{field("书评内容", "content", "", "textarea")}
<button class="r-btn" type="submit">发表</button></form></div>"""


@SITE.page("POST", r"/reviews")
def review_post(req):
    name = req.f("name") or "匿名"
    content = req.f("content") or ""
    REVIEWS.append((name, content, 5))
    if "<script" in content.lower() or "onerror" in content.lower():
        mark(req, SITE, "shop-11")
    return reviews(req)


@SITE.page("GET", r"/help")
def help_page(req):
    page = req.q("page", "about")
    try:
        content = sim.fs_read("/var/www/shop/" + page)
    except FileNotFoundError:
        content = ""
    if "FLAG{" in content:
        mark(req, SITE, "shop-13")
    return f"""<div class="r-hero"><h1>帮助中心</h1><p>配送、退换、发票、门店信息。</p></div>
{top(req)}
<div class="r-cols">
<a class="r-item" href="/r/shop/help?page=about"><b>关于我们</b><span>六年小店</span></a>
<a class="r-item" href="/r/shop/help?page=shipping"><b>配送说明</b><span>满 99 包邮</span></a>
<a class="r-item" href="/r/shop/help?page=refund"><b>退换政策</b><span>七天无理由</span></a>
</div>
<div class="r-card" style="margin-top:16px"><h4>{base.h(page)}</h4><p>{base.h(content) if content else '这个页面还没写。'}</p></div>"""


@SITE.page("GET", r"/login")
def login_get(req):
    nxt = req.q("next", "/r/shop/me")
    if nxt.startswith("http") and "seclab" not in nxt:
        mark(req, SITE, "shop-16")
    return f"""<div class="r-hero"><h1>登录</h1><p>会员与店主共用这个入口。</p></div>
{top(req)}
<div class="r-card"><form method="post" action="/r/shop/login">
{field("用户名", "u", "lin.xiaoyu")}
{field("口令", "p", "")}
<input type="hidden" name="next" value="{base.h(nxt)}">
<button class="r-btn" type="submit">登录</button></form>
<p class="r-note">店主账号也是这个入口。</p></div>"""


@SITE.page("POST", r"/login")
def login_post(req):
    u, p = req.f("u"), req.f("p")
    nxt = req.f("next") or "/r/shop/me"
    if nxt.startswith("http") and "seclab" not in nxt:
        mark(req, SITE, "shop-16")
    if u in USERS and USERS[u].get("pwd", "") == p:
        req.sess["shop_user"] = u
        if u == "admin" and p == "admin123":
            mark(req, SITE, "shop-17")
        return f'<div class="r-hero"><h1>登录成功</h1><p>欢迎，{base.h(USERS[u]["name"])}。</p></div>' \
               f'<p><a class="r-btn" href="{base.h(nxt)}">继续</a></p>'
    ATTEMPTS[u] = ATTEMPTS.get(u, 0) + 1
    return f'<div class="r-hero"><h1>登录失败</h1><p>用户名或口令不正确（第 {ATTEMPTS[u]} 次）。</p></div>' \
           '<p><a class="r-btn ghost" href="/r/shop/login">重试</a></p>'


USERS["lin.xiaoyu"]["pwd"] = "Sunny@2026"
USERS["admin"]["pwd"] = "admin123"
USERS["guest"]["pwd"] = "guest"


@SITE.page("GET", r"/logout")
def logout(req):
    req.sess.pop("shop_user", None)
    return '<div class="r-hero"><h1>已退出</h1></div><p><a class="r-btn" href="/r/shop">回首页</a></p>'


@SITE.page("GET", r"/me")
def me(req):
    u = user(req)
    if u and u.get("role_from_cookie") and u["role"] == "admin":
        mark(req, SITE, "shop-18")
    role = u["role"] if u else "未登录"
    return f"""<div class="r-hero"><h1>我的</h1><p>订单、头像、账户设置。</p></div>
{top(req)}
<div class="r-cols">
  <div class="r-item"><b>我的订单</b><span><a href="/r/shop/orders">查看</a></span></div>
  <div class="r-item"><b>当前角色</b><span>{base.h(role)}</span></div>
</div>
<div class="r-card" style="margin-top:16px"><h4>头像上传</h4>
<form method="post" action="/r/shop/me/avatar">
{field("文件名", "name", "avatar.png")}
{field("说明", "note", "我的头像")}
<button class="r-btn" type="submit">上传</button></form></div>"""


@SITE.page("POST", r"/me/avatar")
def avatar(req):
    name = req.f("name") or "avatar.png"
    sim.FS["/var/www/shop/uploads/" + name] = req.f("note") or ""
    if name.lower().endswith((".phtml", ".php5", ".phar", ".pht")):
        mark(req, SITE, "shop-15")
    return f'<div class="r-hero"><h1>已上传</h1><p>{base.h(name)}</p></div>' \
           f'<p><a class="r-btn ghost" href="/r/shop/uploads/">看看上传目录</a></p>'


@SITE.page("GET", r"/uploads/")
def uploads(req):
    names = sim.fs_list("/var/www/shop/uploads/")
    if names:
        mark(req, SITE, "shop-09")
    rows = "".join(f'<tr><td>{base.h(n)}</td><td><a href="/r/shop/uploads/{base.h(n)}">打开</a></td></tr>' for n in names)
    return f"""<div class="r-hero"><h1>上传目录</h1><p>Index of /uploads/</p></div>
<table class="r-table"><thead><tr><th>名称</th><th></th></tr></thead><tbody>{rows or '<tr><td>（空）</td><td></td></tr>'}</tbody></table>"""


@SITE.page("GET", r"/uploads/([^/]+)")
def upload_file(req, name):
    content = sim.FS.get("/var/www/shop/uploads/" + name, "")
    if name.endswith((".phtml", ".php", ".php5")):
        return f'<div class="r-pre">脚本已执行（模拟）\n{content}\nFLAG: {SHOP_SECRET}</div>'
    return f'<div class="r-pre">{base.h(content)}</div>'


@SITE.page("GET", r"/orders")
def orders(req):
    u = user(req)
    if not u:
        return '<div class="r-hero"><h1>请先登录</h1></div><p><a class="r-btn" href="/r/shop/login">去登录</a></p>'
    rows = "".join(
        f'<tr><td>{o["no"]}</td><td>{o["items"]}</td><td>¥{o["amount"]}</td><td>{o["status"]}</td>'
        f'<td><a href="/r/shop/order/{oid}">详情</a></td></tr>'
        for oid, o in ORDERS.items() if o["uid"] == u["uid"]
    )
    return f"""<div class="r-hero"><h1>我的订单</h1><p>只显示属于你的订单。</p></div>
{top(req)}
<table class="r-table"><thead><tr><th>单号</th><th>商品</th><th>金额</th><th>状态</th><th></th></tr></thead><tbody>{rows or '<tr><td colspan=5>暂无</td></tr>'}</tbody></table>"""


@SITE.page("GET", r"/order/(\d+)")
def order_detail(req, oid):
    oid = int(oid)
    o = ORDERS.get(oid)
    u = user(req)
    if not o:
        return '<div class="r-hero"><h1>订单不存在</h1></div>'
    if u and o["uid"] != u["uid"] and u["role"] != "admin":
        mark(req, SITE, "shop-03")
    return f"""<div class="r-hero"><h1>订单 {base.h(o['no'])}</h1><p>{base.h(o['items'])} · ¥{o['amount']}</p></div>
{top(req)}
<div class="r-card"><p>状态：{o['status']}</p><p class="r-note">下单人 uid：{o['uid']}</p></div>"""


@SITE.page("POST", r"/checkout")
def checkout(req):
    book = int(req.f("book") or 1001)
    qty = int(req.f("qty") or 1)
    price = float(req.f("price") or 0)
    coupon = req.f("coupon") or ""
    real = sim.sql(f"SELECT price FROM books WHERE id={book}")[0][0]
    if price and abs(price - real) > 0.01:
        mark(req, SITE, "shop-05")
    if qty < 0:
        mark(req, SITE, "shop-06")
    total = price * qty
    note = ""
    if coupon:
        c = COUPONS.get(coupon)
        if c:
            with LOCK:
                used = c["used"]
            if used:
                note = "优惠码已使用"
            else:
                time.sleep(0.25)
                with LOCK:
                    c["used"] = True
                    c["times"] += 1
                note = f"优惠码抵扣 10 元（第 {c['times']} 次）"
                total -= 10
    if coupon and COUPONS.get(coupon, {}).get("times", 0) >= 2:
        mark(req, SITE, "shop-07")
    return f"""<div class="r-hero"><h1>结算</h1><p>订单已创建（模拟）。</p></div>
<div class="r-pre">书名：{base.h(str(book))}
数量：{qty}
单价（客户端提交）：{price}　商品真实单价：{real}
{note}
应付：{total}</div>
<p class="r-note">刷新本页不会重复下单。</p>"""


@SITE.page("GET", r"/admin")
def admin_home(req):
    u = user(req)
    if not u or u["role"] != "admin":
        mark(req, SITE, "shop-01")
    return f"""<div class="r-hero"><h1>店铺后台</h1><p>订单、商品、设置。</p></div>
{top(req)}
<div class="r-cols">
<a class="r-item" href="/r/shop/admin/orders"><b>订单管理</b><span>查看全部订单</span></a>
<a class="r-item" href="/r/shop/admin/orders.csv"><b>订单导出</b><span>CSV（含联系方式）</span></a>
<a class="r-item" href="/r/shop/admin/goods"><b>商品管理</b><span>改价 / 上下架</span></a>
<a class="r-item" href="/r/shop/admin/export"><b>报表导出</b><span>按格式生成</span></a>
</div>"""


@SITE.page("GET", r"/admin/orders")
def admin_orders(req):
    rows = "".join(
        f'<tr><td>{o["no"]}</td><td>{o["items"]}</td><td>¥{o["amount"]}</td><td>{o["status"]}</td></tr>'
        for o in ORDERS.values()
    )
    return f"""<div class="r-hero"><h1>订单管理</h1><p>全部订单。</p></div>
<table class="r-table"><thead><tr><th>单号</th><th>商品</th><th>金额</th><th>状态</th></tr></thead><tbody>{rows}</tbody></table>"""


@SITE.page("GET", r"/admin/orders\.csv")
def admin_csv(req):
    mark(req, SITE, "shop-02")
    lines = ["单号,收货人,手机号,金额"]
    lines += [
        "SG-5001,林小雨,13812342210,168.00",
        "SG-5002,王倩,13998765432,59.00",
        "SG-5003,赵磊,13711112222,238.00",
    ]
    return f'<div class="r-pre">{base.h(chr(10).join(lines))}</div>'


@SITE.page("POST", r"/admin/goods/price")
def admin_price(req):
    u = user(req)
    if not u or u["role"] != "admin":
        mark(req, SITE, "shop-04")
    bid = int(req.f("id") or 1001)
    price = req.f("price") or "0"
    return f'<div class="r-hero"><h1>已改价</h1><p>商品 {bid} → ¥{base.h(price)}</p></div>'


@SITE.page("GET", r"/admin/goods")
def admin_goods(req):
    rows = sim.sql("SELECT id,title,price,stock FROM books")
    body = "".join(
        f'<tr><td>{r[0]}</td><td>{base.h(r[1])}</td><td>¥{r[2]}</td><td>{r[3]}</td>'
        f'<td><form method="post" action="/r/shop/admin/goods/price">'
        f'<input type="hidden" name="id" value="{r[0]}">'
        f'<input class="r-input" style="width:90px;display:inline-block" name="price" value="{r[2]}">'
        f'<button class="r-btn" type="submit">改价</button></form></td></tr>'
        for r in rows
    )
    return f"""<div class="r-hero"><h1>商品管理</h1></div>
<table class="r-table"><thead><tr><th>id</th><th>书名</th><th>价格</th><th>库存</th><th>操作</th></tr></thead><tbody>{body}</tbody></table>"""


@SITE.page("GET", r"/admin/export")
def admin_export(req):
    fmt = req.q("fmt")
    out = ""
    if fmt:
        res = sim.shell("reportgen --format " + fmt)
        out = f'<div class="r-pre">{base.h(res)}</div>'
        if "FLAG{" in res:
            mark(req, SITE, "shop-14")
    return f"""<div class="r-hero"><h1>报表导出</h1><p>生成当日销售报表。</p></div>
{get_form("/r/shop/admin/export", '<label class="r-lab">格式（pdf / csv）<input class="r-input" name="fmt" value="pdf"></label>', "导出")}
{out}"""


@SITE.page("GET", r"/backup/shop\.zip")
def backup(req):
    mark(req, SITE, "shop-08")
    body = """PK\\x03\\x04 (模拟压缩包)
  backup/config.php
  backup/.env
  backup/orders.sql

.env:
DB_USER=shop
DB_PASS=Sh0p@2026
APP_SECRET=SG-SECRET-9f2c"""
    return f'<div class="r-pre">{base.h(body)}</div><p class="r-note">下载完成（模拟）</p>'


@SITE.page("GET", r"/found")
def found(req):
    return base.found_page(SITE, req)


SHOP_SECRET = "SG-SECRET-9f2c"

SIM_FILES = {
    "/var/www/shop/about": "拾光书店，2019 年开在中山路，只卖五本书，但每本都读过。",
    "/var/www/shop/shipping": "满 99 元包邮，偏远地区补差价。",
    "/var/www/shop/refund": "七天无理由退换，需保持塑封完好。",
}
for _p, _c in SIM_FILES.items():
    sim.FS[_p] = _c
sim.fs_write("/flag-shop.txt", "FLAG{shop-file-read}")
sim.fs_write("/var/flag-shop.txt", "FLAG{shop-file-read}")
