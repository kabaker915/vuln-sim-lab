"""复习模式：随机抽一关，只给业务场景，先说它属于哪一类，再展开答案。

学习即复习：每次打开都先做一次"归类判断"，而不是重看一遍笔记。
"""

from __future__ import annotations

import random

from .core import CATS, LEVELS, Resp, h, layout, route

CAT_NAMES = {c["id"]: c["name"] for c in CATS}


def _all_levels():
    return [lv for c in CATS for lv in c["levels"]]


def _pick(req):
    levels = _all_levels()
    last = req.sess.get("review_last")
    pool = [lv for lv in levels if lv.id != last] or levels
    lv = random.choice(pool)
    req.sess["review_last"] = lv.id
    return lv


def _stats(req):
    right, total = req.sess.get("review_right", 0), req.sess.get("review_total", 0)
    return right, total


def _page(req, feedback=""):
    lv = _pick(req)
    right, total = _stats(req)
    options = "".join(
        f'<option value="{c["id"]}">{h(c["name"])}</option>' for c in CATS
    )
    body = f"""
<h2>复习模式</h2>
<p class="lede">只给你业务场景，先说它属于哪一类。答完再决定要不要进去打。</p>
<div class="card">
  <p class="muted">累计：答对 {right} / 共 {total}</p>
  <p style="color:#e6e9ef;font-size:14px;line-height:1.7">{h(lv.story)}</p>
  <p class="muted" style="margin-top:10px">目标：{h(lv.goal)}</p>
  <form method="post" action="/review">
    <input type="hidden" name="lid" value="{lv.id}">
    <label>它属于哪一类？
      <select name="pick" style="width:100%;margin-top:5px;background:#0d1014;border:1px solid #262c36;color:#e6e9ef;padding:8px;border-radius:7px">
        {options}
      </select>
    </label>
    <button type="submit">提交判断</button>
  </form>
</div>
{feedback}
<div class="card">
  <h3>怎么用</h3>
  <p class="muted">答对了也进去打一遍——认出来 ≠ 打得下来。答错了先回笔记对应那一页，读完再来。</p>
  <p><a href="/">回关卡目录</a>　·　<a href="/">看笔记索引</a></p>
</div>"""
    return Resp(200, layout(req, body))


def _answer(req):
    lid = req.f("lid")
    pick = req.f("pick")
    lv = LEVELS.get(lid)
    if not lv:
        return _page(req)
    right, total = _stats(req)
    total += 1
    ok = pick == lv.cat
    if ok:
        right += 1
    req.sess["review_right"], req.sess["review_total"] = right, total
    req.sess["review_last"] = lid
    verdict = (
        '<div class="card win"><h3>判断正确</h3><p>sink 是「%s」。进去打一遍，确认你的判断能落地。</p></div>'
        % h(CAT_NAMES.get(lv.cat, lv.cat))
        if ok
        else '<div class="card bad"><h3>判断错了</h3><p>你选的是「%s」，正确答案是「%s」。</p></div>'
        % (h(CAT_NAMES.get(pick, pick)), h(CAT_NAMES.get(lv.cat, lv.cat)))
    )
    detail = f"""
<div class="card">
  <p><b>这一关</b>：{h(lv.title)}</p>
  <p class="muted">入口 / 判断依据：{h(lv.goal)}</p>
  <p class="muted">先别展开提示，进去自己走一遍四步：列入口 → 猜终点 → 最小探针 → 成对对照。</p>
  <p><a href="/lab/{lv.id}">进入关卡 ›</a>　<a href="/review">下一题 ›</a></p>
</div>"""
    return _page(req, verdict + detail)


route("GET", r"/review", lambda req: _page(req))
route("POST", r"/review", lambda req: _answer(req))
