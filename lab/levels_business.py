"""业务类：业务逻辑（3）· 竞态（3）"""

from __future__ import annotations

import threading
import time

from . import sim
from .core import LEVELS, STATE, card, form, h, level, pre

RACE_LOCK = threading.Lock()


def _race_state(lid, **init):
    return STATE["race"].setdefault(lid, dict(init))


# ==================================================================== 逻辑


@level(
    "LOGIC",
    "logic-1",
    "业务逻辑 · 数量为负",
    "购物车按“单价 × 数量”算总价，服务端只校验数量是数字，不校验范围。",
    "让订单总金额变成负数并且下单成功。",
    "数量填 -1。金额 = 129 × (-1)。服务端没有重算校验。",
)
def logic1(req):
    flag = LEVELS["logic-1"].flag
    out = ""
    won = False
    if req.f("qty"):
        try:
            qty = int(req.f("qty"))
        except ValueError:
            qty = 0
            out = pre("数量必须是整数")
        price = 129.0
        total = price * qty
        out = pre(f"单价：{price}\n数量：{qty}\n应付：{total}")
        if total < 0:
            won = True
            out += pre(f"订单已创建（金额为负）。\nFLAG: {flag}")
    body = card("购物车 · 青禾保温杯", form("/lab/logic-1", [("数量", "qty", "1")], submit="下单"))
    return {"body": body, "out": out, "won": won}


@level(
    "LOGIC",
    "logic-2",
    "业务逻辑 · 状态跳跃",
    "订单状态机：待支付 → 已支付 → 已发货。前端按顺序显示按钮，服务端每个接口都能直接调。",
    "跳过支付，直接确认发货。",
    "直接请求最后一步的接口。状态机只在前端。",
)
def logic2(req):
    flag = LEVELS["logic-2"].flag
    st = req.sess.setdefault("order", {"status": "待支付", "paid": False})
    out = pre(f"当前状态：{st['status']}　已支付：{st['paid']}")
    won = False
    step = req.f("step") or req.q("step")
    if step == "ship":
        st["status"] = "已发货"
        won = True
        out += pre(f"已发货（未支付也放行）。\nFLAG: {flag}")
    elif step == "pay":
        st["paid"] = True
        st["status"] = "已支付"
        out += pre("已支付")
    body = card(
        "订单操作",
        form("/lab/logic-2", [("操作", "step", "ship")], submit="执行")
        + '<p class="muted">可用操作：pay / ship。前端只显示当前允许的那一个。</p>',
    )
    return {"body": body, "out": out, "won": won}


@level(
    "LOGIC",
    "logic-3",
    "业务逻辑 · 信任客户端价格",
    "结算接口接收 price 字段，服务端直接用它算钱，没有拿商品表里的价格重算。",
    "用 0.01 元买下 129 元的保温杯。",
    "把 price 改成 0.01。服务端信任了客户端提交的金额。",
)
def logic3(req):
    flag = LEVELS["logic-3"].flag
    out = ""
    won = False
    if req.f("price"):
        try:
            price = float(req.f("price"))
        except ValueError:
            price = 999
        out = pre(f"商品：青禾保温杯（标价 129.00）\n客户端提交价格：{price}")
        if price < 1:
            won = True
            out += pre(f"订单成立，实付 {price} 元。\nFLAG: {flag}")
    body = card("结算", form("/lab/logic-3", [("price", "price", "129.00")], submit="支付"))
    return {"body": body, "out": out, "won": won}


# ==================================================================== 竞态

RACE_SCRIPT = """
<script>
function race(url, body, n){
  var reqs = [];
  for (var i=0;i<n;i++){ reqs.push(fetch(url, {method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: body})); }
  Promise.all(reqs).then(function(){ location.reload(); });
}
</script>"""


@level(
    "RACE",
    "race-1",
    "竞态 · 兑换码只能用一次",
    "兑换接口的逻辑是：先查“用过了吗”，再写“已使用”，中间隔了几十毫秒。",
    "让同一个兑换码被成功使用两次。",
    "顺序重放会被第二次检查挡住。必须并发——点下面的“并发 10 次”。",
)
def race1(req):
    flag = LEVELS["race-1"].flag
    st = _race_state("race-1", used=False, ok=0)
    out = ""
    if req.f("code"):
        with RACE_LOCK:
            used = st["used"]
        if used:
            out = pre("兑换失败：该码已被使用")
        else:
            time.sleep(0.25)  # 故意拉宽检查与写入之间的窗口
            with RACE_LOCK:
                st["used"] = True
                st["ok"] += 1
            out = pre(f"兑换成功（第 {st['ok']} 次）")
    won = st["ok"] >= 2
    if won:
        out += pre(f"同一兑换码被使用了 {st['ok']} 次。\nFLAG: {flag}")
    body = card("兑换码", form("/lab/race-1", [("兑换码", "code", "SIM-2026")], submit="兑换"))
    body += card(
        "并发工具",
        '<button onclick="race(\'/lab/race-1\', \'code=SIM-2026\', 10)">并发 10 次</button>',
    )
    return {"body": body, "out": out, "won": won, "script": RACE_SCRIPT}


@level(
    "RACE",
    "race-2",
    "竞态 · 库存超卖",
    "库存只剩 1 件。下单逻辑：查库存 → 判断够 → 扣减。",
    "让两笔订单同时成立（超卖）。",
    "同样要并发。扣减不是原子操作。",
)
def race2(req):
    flag = LEVELS["race-2"].flag
    st = _race_state("race-2", stock=1, sold=0)
    out = ""
    if req.f("buy"):
        with RACE_LOCK:
            stock = st["stock"]
        if stock <= 0:
            out = pre("下单失败：库存不足")
        else:
            time.sleep(0.25)
            with RACE_LOCK:
                st["stock"] -= 1
                st["sold"] += 1
            out = pre(f"下单成功（已售 {st['sold']} 件，剩余 {st['stock']}）")
    won = st["sold"] >= 2
    if won:
        out += pre(f"库存 1 件卖出 {st['sold']} 件。\nFLAG: {flag}")
    body = card("秒杀", form("/lab/race-2", [("buy", "buy", "1")], submit="下单"))
    body += card("并发工具", '<button onclick="race(\'/lab/race-2\', \'buy=1\', 10)">并发 10 次</button>')
    return {"body": body, "out": out, "won": won, "script": RACE_SCRIPT}


@level(
    "RACE",
    "race-3",
    "竞态 · 余额重复提现",
    "账户余额 100。提现逻辑：查余额 → 判断够 → 扣减 → 打款。",
    "让余额被提成负数。",
    "并发提现。这是最典型的“先查后改”。",
)
def race3(req):
    flag = LEVELS["race-3"].flag
    st = _race_state("race-3", balance=100.0, paid=0)
    out = ""
    if req.f("amount"):
        try:
            amount = float(req.f("amount"))
        except ValueError:
            amount = 0
        with RACE_LOCK:
            balance = st["balance"]
        if balance < amount:
            out = pre(f"提现失败：余额 {balance} 不足 {amount}")
        else:
            time.sleep(0.25)
            with RACE_LOCK:
                st["balance"] -= amount
                st["paid"] += amount
            out = pre(f"提现成功 {amount} 元，余额 {st['balance']}")
    won = st["balance"] < 0
    if won:
        out += pre(f"余额被提到负数：{st['balance']}。\nFLAG: {flag}")
    body = card("余额提现", form("/lab/race-3", [("金额", "amount", "100")], submit="提现"))
    body += card("并发工具", '<button onclick="race(\'/lab/race-3\', \'amount=100\', 10)">并发 10 次</button>')
    body += card("账户", pre(f"当前余额：{st['balance']}"))
    return {"body": body, "out": out, "won": won, "script": RACE_SCRIPT}
