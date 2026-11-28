"""华三命令练习自测：10 个任务各跑一遍标准解，断言页面出现完成标记。"""

from __future__ import annotations

import http.cookiejar
import sys
import threading
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from lab import core, h3c

PORT = 8143
BASE = f"http://127.0.0.1:{PORT}"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        BASE + path, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST"
    )
    with opener.open(req, timeout=15) as r:
        return r.read().decode("utf-8", "replace")


def get(path):
    with opener.open(BASE + path, timeout=15) as r:
        return r.read().decode("utf-8", "replace")


SOLUTIONS = {
    "vlan": ["system-view", "vlan 10", "quit", "interface GigabitEthernet0/0",
             "port link-type access", "port access vlan 10"],
    "trunk": ["system-view", "interface GigabitEthernet0/1", "port link-type trunk",
              "port trunk permit vlan 10 20"],
    "ip": ["system-view", "interface GigabitEthernet0/0", "ip address 192.168.10.1 24", "undo shutdown"],
    "acl-basic": ["system-view", "acl basic 2000", "rule 5 permit source 192.168.10.0 0.0.0.255",
                  "rule 10 deny", "quit", "interface GigabitEthernet0/0", "packet-filter 2000 inbound"],
    "acl-adv": ["system-view", "acl advanced 3000",
                "rule 5 deny tcp source 10.1.1.0 0.0.0.255 destination-port eq 80",
                "rule 10 permit", "quit", "interface GigabitEthernet0/0", "packet-filter 3000 inbound"],
    "acl-wildcard": ["system-view", "acl advanced 3001",
                     "rule 5 permit tcp source 192.168.10.0 0.0.0.63 destination-port eq 443",
                     "rule 10 deny", "quit", "interface GigabitEthernet0/0", "packet-filter 3001 inbound"],
    "stp": ["system-view", "stp mode rstp", "stp priority 4096"],
    "vrrp": ["system-view", "interface GigabitEthernet0/0",
             "vrrp vrid 1 virtual-ip 192.168.10.254", "vrrp vrid 1 priority 120"],
    "ospf": ["system-view", "ospf 1 router-id 1.1.1.1", "area 0", "network 192.168.10.0 0.0.0.255"],
    "bgp": ["system-view", "bgp 100", "router-id 1.1.1.1", "peer 10.0.0.2 as-number 200",
            "network 192.168.10.0 24"],
}


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), core.App)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    fails = []
    for task in h3c.TASKS:
        post("/h3c/reset", {})
        cmds = SOLUTIONS[task["id"]]
        post("/h3c/exec", {"cmd": "\n".join(cmds), "mode": "user"})
        page = get("/h3c")
        ok = f"✓ {task['title']}" in page
        print(("  [ OK ] " if ok else "  [FAIL] ") + task["id"])
        if not ok:
            fails.append(task["id"])

    # ACL 边界再验一次：拒绝网段应真的被拒
    post("/h3c/reset", {})
    post("/h3c/exec", {"cmd": "\n".join(SOLUTIONS["acl-basic"]), "mode": "user"})
    cases = [
        ("192.168.10.5", "8.8.8.8", 80, "permit"),
        ("192.168.20.5", "8.8.8.8", 80, "deny"),
        ("192.168.10.255", "8.8.8.8", 22, "permit"),
    ]
    for src, dst, port, expect in cases:
        got = h3c.acl_match(2000, src, dst, port)
        if got != expect:
            fails.append(f"acl-match {src}->{dst}:{port} 期望 {expect} 实际 {got}")

    print("-" * 46)
    if fails:
        print(f"失败 {len(fails)}：{fails}")
        server.shutdown()
        sys.exit(1)
    print("全部通过：10 个配置任务 + ACL 报文匹配")


if __name__ == "__main__":
    main()
