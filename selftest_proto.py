"""协议区自测：13 个协议页 + 39 道题 + 4 个计算练习。"""

from __future__ import annotations

import http.cookiejar
import sys
import threading
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from lab import core
from lab.proto import BGP, STP
from lab.proto_data import PROTOCOLS

PORT = 8131
BASE = f"http://127.0.0.1:{PORT}"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path):
    with opener.open(BASE + path, timeout=15) as r:
        return r.read().decode("utf-8", "replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST"
    )
    with opener.open(req, timeout=15) as r:
        return r.read().decode("utf-8", "replace")


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), core.App)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    fails = []
    idx = get("/proto")
    for p in PROTOCOLS:
        if p["name"] not in idx:
            fails.append((p["id"], "列表未显示"))
        page = get(f"/proto/{p['id']}")
        if "本质" not in page:
            fails.append((p["id"], "详情页异常"))
        for i, q in enumerate(p["quiz"]):
            out = post(f"/proto/{p['id']}/quiz", {"qi": i, "pick": q["a"]})
            if "对" not in out or "不对" in out:
                fails.append((f"{p['id']}#{i + 1}", "答对却判错"))
    print(f"协议页与题目：{len(PROTOCOLS)} 页 / {sum(len(p['quiz']) for p in PROTOCOLS)} 题")

    # IPv4：192.168.10.37/26 -> 网络 .0，广播 .63，可用 62
    out = post("/proto/ipv4/sim", {
        "ip": "192.168.10.37", "prefix": "26",
        "ans_net": "192.168.10.0", "ans_bcast": "192.168.10.63", "ans_hosts": "62",
    })
    if "可用主机数 62" not in out:
        fails.append(("ipv4-sim", "判定或计算错误"))

    s = STP["0"]
    out = post("/proto/stp/sim", {"s": "0", "root": s["root"], "blocked": s["blocked"]})
    if "根桥 SW2" not in out:
        fails.append(("stp-sim", "判定或计算错误"))

    out = post("/proto/vrrp/sim", {"r1": "120", "r2": "100", "master": "R1", "t": "3.6"})
    if "接管时间" not in out or "不对" in out:
        fails.append(("vrrp-sim", "判定或计算错误"))

    b = BGP[1]
    out = post("/proto/bgp/sim", {"s": "1", "pick": str(b["best"])})
    if "最优是" not in out or "不对" in out:
        fails.append(("bgp-sim", "判定或计算错误"))

    print("-" * 46)
    if fails:
        print(f"失败 {len(fails)}：")
        for k, why in fails:
            print(f"  - {k}: {why}")
        server.shutdown()
        sys.exit(1)
    print("全部通过：13 协议 / 39 题 / 4 个计算练习")


if __name__ == "__main__":
    main()
