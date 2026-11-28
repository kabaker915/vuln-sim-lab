"""华三（H3C Comware）命令练习：ACL 专项 + 各协议配置任务。

实现方式：一个极简 CLI 模拟器（只认练习需要的命令），配置写进内存设备状态；
任务判定看设备状态 + 报文模拟，不看命令字符串。所以同一目标有多种写法都能过。
"""

from __future__ import annotations

import ipaddress
import re

from .core import Resp, card, h, layout, route

DEV: dict = {}


def reset_dev():
    DEV.clear()
    DEV.update(
        {
            "sysname": "H3C",
            "interfaces": {
                "GigabitEthernet0/0": {"ip": None, "prefix": None, "up": False, "link_type": None,
                                       "vlan": None, "trunk_vlans": [], "acl_in": None, "acl_out": None,
                                       "vrrp": {}},
                "GigabitEthernet0/1": {"ip": None, "prefix": None, "up": False, "link_type": None,
                                       "vlan": None, "trunk_vlans": [], "acl_in": None, "acl_out": None,
                                       "vrrp": {}},
            },
            "vlans": {},
            "acls": {},
            "stp": {"mode": None, "priority": None},
            "ospf": {"pid": None, "router_id": None, "areas": {}},
            "bgp": {"as": None, "router_id": None, "peers": [], "networks": []},
            "saved": False,
            "commands": [],
        }
    )


reset_dev()

IFACE_ALIAS = {
    "g0/0": "GigabitEthernet0/0",
    "ge0/0": "GigabitEthernet0/0",
    "gi0/0": "GigabitEthernet0/0",
    "gigabitethernet0/0": "GigabitEthernet0/0",
    "g0/1": "GigabitEthernet0/1",
    "ge0/1": "GigabitEthernet0/1",
    "gi0/1": "GigabitEthernet0/1",
    "gigabitethernet0/1": "GigabitEthernet0/1",
}


def _iface(name):
    return IFACE_ALIAS.get(name.lower(), name)


def _prompt(mode):
    if mode == "user":
        return f"<{DEV['sysname']}>"
    if mode == "system":
        return f"[{DEV['sysname']}]"
    if mode.startswith("interface:"):
        return f"[{DEV['sysname']}-{mode.split(':', 1)[1]}]"
    if mode.startswith("acl:"):
        return f"[{DEV['sysname']}-acl-{mode.split(':', 1)[1]}]"
    if mode.startswith("ospf:"):
        return f"[{DEV['sysname']}-ospf-{mode.split(':', 1)[1]}]"
    if mode.startswith("ospfarea:"):
        return f"[{DEV['sysname']}-ospf-{mode.split(':', 1)[1]}-area-0]"
    if mode.startswith("bgp:"):
        return f"[{DEV['sysname']}-bgp-{mode.split(':', 1)[1]}]"
    if mode.startswith("vlan:"):
        return f"[{DEV['sysname']}-vlan{mode.split(':', 1)[1]}]"
    return f"[{DEV['sysname']}]"


def _err(line):
    return f"  % Unrecognized command found at '^' position: {line}"


def _ip_arg(tokens, i):
    """解析 IP + 掩码（点分或前缀长度）。"""
    ip = tokens[i]
    if i + 1 < len(tokens):
        nxt = tokens[i + 1]
        if "." in nxt:
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{nxt}").prefixlen
        else:
            prefix = int(nxt)
        return ip, prefix, 2
    return ip, 32, 1


def _wildcard_to_prefix(ip, wildcard):
    mask = int(ipaddress.IPv4Address(wildcard)) ^ 0xFFFFFFFF
    return ipaddress.IPv4Network(f"{ip}/{ipaddress.IPv4Address(mask)}", strict=False)


def _parse_rule(tokens):
    """rule [id] permit|deny [proto] [source ...] [destination ...] [destination-port eq N]"""
    idx = 1
    rid = None
    if idx < len(tokens) and tokens[idx].isdigit():
        rid = int(tokens[idx])
        idx += 1
    if idx >= len(tokens) or tokens[idx] not in ("permit", "deny"):
        return None
    action = tokens[idx]
    idx += 1
    proto = "ip"
    if idx < len(tokens) and tokens[idx] in ("ip", "tcp", "udp", "icmp"):
        proto = tokens[idx]
        idx += 1
    rule = {"id": rid or 5, "action": action, "proto": proto,
            "src": None, "dst": None, "dport": None}
    while idx < len(tokens):
        t = tokens[idx]
        if t == "source":
            idx += 1
            if idx < len(tokens) and tokens[idx] == "any":
                idx += 1
            else:
                ip = tokens[idx]
                wild = tokens[idx + 1] if idx + 1 < len(tokens) else "0.0.0.0"
                idx += 2
                rule["src"] = _wildcard_to_prefix(ip, wild)
        elif t == "destination":
            idx += 1
            if idx < len(tokens) and tokens[idx] == "any":
                idx += 1
            else:
                ip = tokens[idx]
                wild = tokens[idx + 1] if idx + 1 < len(tokens) else "0.0.0.0"
                idx += 2
                rule["dst"] = _wildcard_to_prefix(ip, wild)
        elif t in ("destination-port", "source-port") and t == "destination-port":
            idx += 1
            if idx < len(tokens) and tokens[idx] == "eq":
                idx += 1
                if idx < len(tokens) and tokens[idx].isdigit():
                    rule["dport"] = int(tokens[idx])
                    idx += 1
            else:
                idx += 1
        else:
            idx += 1
    return rule


def acl_match(acl_number, src, dst, dport, proto="tcp"):
    """返回 permit / deny。未匹配任何规则时默认 permit（与设备默认一致）。"""
    acl = DEV["acls"].get(str(acl_number))
    if not acl:
        return "permit"
    for rule in sorted(acl["rules"], key=lambda r: r["id"]):
        if rule["proto"] not in ("ip", proto):
            continue
        if rule["src"] and ipaddress.IPv4Address(src) not in rule["src"]:
            continue
        if rule["dst"] and ipaddress.IPv4Address(dst) not in rule["dst"]:
            continue
        if rule["dport"] is not None and rule["dport"] != dport:
            continue
        return rule["action"]
    return "permit"


def execute(text, mode="user"):
    out = []
    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            continue
        out.append(_prompt(mode) + " " + line)
        DEV["commands"].append(line)
        tokens = line.split()
        cmd = tokens[0].lower()
        prompt_before = mode

        if cmd == "system-view":
            mode = "system"
        elif cmd in ("quit", "exit"):
            if mode == "system":
                mode = "user"
            elif mode.startswith("ospfarea:"):
                mode = "ospf:" + mode.split(":", 1)[1]
            elif ":" in mode:
                mode = "system"
        elif cmd == "return":
            mode = "user"
        elif cmd == "sysname" and len(tokens) > 1:
            DEV["sysname"] = tokens[1]
        elif cmd == "display":
            out.extend(_display(tokens[1:]))
        elif cmd == "save":
            DEV["saved"] = True
            out.append("  Saving the configuration... Done.")
        elif cmd == "ping" and len(tokens) > 1:
            out.append(f"  PING {tokens[1]}: 56 data bytes, press CTRL_C to break")
            out.append(f"  Reply from {tokens[1]}: bytes=56 Sequence=1 ttl=255 time=1 ms")
        elif cmd == "undo":
            out.append("  Undo succeeded.")
        # ---------------- system view
        elif mode == "system" and cmd == "interface" and len(tokens) > 1:
            mode = "interface:" + _iface(tokens[1])
        elif mode == "system" and cmd == "vlan" and len(tokens) > 1:
            vid = int(tokens[1])
            DEV["vlans"].setdefault(vid, {"name": f"VLAN {vid:04d}", "ports": []})
            mode = "vlan:" + str(vid)
        elif mode == "system" and cmd == "acl" and len(tokens) > 2:
            num = tokens[2]
            kind = tokens[1]
            if kind not in ("basic", "advanced"):
                out.append(_err(line))
            else:
                DEV["acls"].setdefault(num, {"type": kind, "rules": []})
                mode = "acl:" + num
        elif mode == "system" and cmd == "stp":
            if len(tokens) > 2 and tokens[1] == "mode":
                DEV["stp"]["mode"] = tokens[2]
            elif len(tokens) > 2 and tokens[1] == "priority":
                DEV["stp"]["priority"] = int(tokens[2])
                DEV["stp"].setdefault("mode", "rstp")
        elif mode == "system" and cmd == "ospf" and len(tokens) > 1:
            DEV["ospf"]["pid"] = tokens[1]
            if len(tokens) > 3 and tokens[2] == "router-id":
                DEV["ospf"]["router_id"] = tokens[3]
            mode = "ospf:" + tokens[1]
        elif mode == "system" and cmd == "bgp" and len(tokens) > 1:
            DEV["bgp"]["as"] = tokens[1]
            mode = "bgp:" + tokens[1]
        # ---------------- interface view
        elif mode.startswith("interface:") and cmd == "ip" and len(tokens) > 2 and tokens[1] == "address":
            name = mode.split(":", 1)[1]
            ip, prefix, _ = _ip_arg(tokens, 2)
            DEV["interfaces"][name].update({"ip": ip, "prefix": prefix, "up": True})
        elif mode.startswith("interface:") and cmd == "shutdown":
            DEV["interfaces"][mode.split(":", 1)[1]]["up"] = False
        elif mode.startswith("interface:") and cmd == "port":
            name = mode.split(":", 1)[1]
            itf = DEV["interfaces"][name]
            if len(tokens) > 2 and tokens[1] == "link-type":
                itf["link_type"] = tokens[2]
            elif len(tokens) > 3 and tokens[1] == "access" and tokens[2] == "vlan":
                itf["vlan"] = int(tokens[3])
            elif len(tokens) > 3 and tokens[1] == "trunk" and tokens[2] == "permit":
                itf["trunk_vlans"] = [int(x) for x in tokens[3:] if x.isdigit()]
        elif mode.startswith("interface:") and cmd == "vrrp":
            name = mode.split(":", 1)[1]
            itf = DEV["interfaces"][name]
            if len(tokens) > 4 and tokens[1] == "vrid":
                vrid = tokens[2]
                if tokens[3] == "virtual-ip":
                    itf["vrrp"].setdefault(vrid, {})["virtual_ip"] = tokens[4]
                elif tokens[3] == "priority":
                    itf["vrrp"].setdefault(vrid, {})["priority"] = int(tokens[4])
        elif mode.startswith("interface:") and cmd == "packet-filter" and len(tokens) > 2:
            name = mode.split(":", 1)[1]
            if tokens[2] == "inbound":
                DEV["interfaces"][name]["acl_in"] = tokens[1]
            elif tokens[2] == "outbound":
                DEV["interfaces"][name]["acl_out"] = tokens[1]
        # ---------------- acl view
        elif mode.startswith("acl:") and cmd == "rule":
            num = mode.split(":", 1)[1]
            rule = _parse_rule(tokens)
            if rule is None:
                out.append(_err(line))
            else:
                DEV["acls"][num]["rules"].append(rule)
        elif mode.startswith("acl:") and cmd == "description":
            pass
        # ---------------- vlan view
        elif mode.startswith("vlan:") and cmd == "port" and len(tokens) > 2:
            vid = int(mode.split(":", 1)[1])
            DEV["vlans"][vid]["ports"].append(_iface(tokens[2]))
        elif mode.startswith("vlan:") and cmd == "name" and len(tokens) > 1:
            vid = int(mode.split(":", 1)[1])
            DEV["vlans"][vid]["name"] = tokens[1]
        # ---------------- ospf view
        elif mode.startswith("ospf:") and cmd == "router-id" and len(tokens) > 1:
            DEV["ospf"]["router_id"] = tokens[1]
        elif mode.startswith("ospf:") and cmd == "area" and len(tokens) > 1:
            mode = "ospfarea:" + mode.split(":", 1)[1]
            DEV["ospf"]["areas"].setdefault(tokens[1], [])
        elif mode.startswith("ospfarea:") and cmd == "network" and len(tokens) > 2:
            dev_area = DEV["ospf"]["areas"].setdefault("0", [])
            net = ipaddress.IPv4Network(f"{tokens[1]}/{tokens[2]}", strict=False)
            dev_area.append(str(net))
        # ---------------- bgp view
        elif mode.startswith("bgp:") and cmd == "router-id" and len(tokens) > 1:
            DEV["bgp"]["router_id"] = tokens[1]
        elif mode.startswith("bgp:") and cmd == "peer" and len(tokens) > 3:
            DEV["bgp"]["peers"].append({"ip": tokens[1], "as": tokens[3]})
        elif mode.startswith("bgp:") and cmd == "network" and len(tokens) > 2:
            try:
                net = ipaddress.IPv4Network(f"{tokens[1]}/{tokens[2]}", strict=False)
            except ValueError:
                net = tokens[1]
            DEV["bgp"]["networks"].append(str(net))
        else:
            out.append(_err(line))
        # 提示符可能变了
        out.append("") if False else None
    return out, mode


def _display(args):
    out = []
    key = " ".join(args).lower()
    if key.startswith("current-configuration") or key == "cur":
        out.append("#")
        out.append(f" sysname {DEV['sysname']}")
        for num, acl in DEV["acls"].items():
            out.append(f" acl {acl['type']} {num}")
            for r in sorted(acl["rules"], key=lambda x: x["id"]):
                parts = [f"  rule {r['id']}", r["action"]]
                if r["proto"] != "ip":
                    parts.append(r["proto"])
                if r["src"]:
                    parts.append(f"source {r['src'].network_address} {ipaddress.IPv4Address(int(r['src'].netmask) ^ 0xFFFFFFFF)}")
                if r["dport"]:
                    parts.append(f"destination-port eq {r['dport']}")
                out.append(" ".join(parts))
        for name, itf in DEV["interfaces"].items():
            if itf["ip"]:
                out.append(f" interface {name}")
                out.append(f"  ip address {itf['ip']} {itf['prefix']}")
                if itf["acl_in"]:
                    out.append(f"  packet-filter {itf['acl_in']} inbound")
        return out
    if key.startswith("acl"):
        num = args[-1]
        acl = DEV["acls"].get(num)
        if not acl:
            return [f"  ACL {num} does not exist."]
        out.append(f"ACL {num} ({'Basic' if acl['type'] == 'basic' else 'Advanced'} ACL):")
        for r in sorted(acl["rules"], key=lambda x: x["id"]):
            src = f"source {r['src'].network_address} {ipaddress.IPv4Address(int(r['src'].netmask) ^ 0xFFFFFFFF)}" if r["src"] else ""
            dst = f"destination {r['dst'].network_address}" if r["dst"] else ""
            port = f"destination-port eq {r['dport']}" if r["dport"] else ""
            out.append(f"  rule {r['id']} {r['action']} {r['proto']} {src} {dst} {port}".replace("  ", " "))
        return out
    if key.startswith("ip interface"):
        for name, itf in DEV["interfaces"].items():
            ip = f"{itf['ip']}/{itf['prefix']}" if itf["ip"] else "unassigned"
            out.append(f"{name:24} {ip:20} {'UP' if itf['up'] else 'DOWN'}")
        return out
    if key.startswith("vlan"):
        for vid, v in DEV["vlans"].items():
            out.append(f"VLAN {vid}: {v['name']}  ports: {', '.join(v['ports']) or '-'}")
        return out or ["  No VLAN."]
    if key.startswith("stp"):
        out.append(f"  STP mode: {DEV['stp'].get('mode') or 'default'}")
        out.append(f"  Bridge priority: {DEV['stp'].get('priority') or 32768}")
        return out
    return ["  % 这个 display 命令不在本练习范围内，试试 display acl / display ip interface brief / display current-configuration。"]


# ------------------------------------------------------------------ 任务


def _acl_applied(num, port="GigabitEthernet0/0", direction="inbound"):
    itf = DEV["interfaces"].get(port, {})
    return (itf.get("acl_in") if direction == "inbound" else itf.get("acl_out")) == str(num)


TASKS = [
    {
        "id": "vlan",
        "title": "01 VLAN 与 Access 口",
        "goal": "创建 VLAN 10，把 GigabitEthernet0/0 配置为 access 口并划入 VLAN 10。",
        "hint": "system-view → vlan 10 → quit → interface GigabitEthernet0/0 → port link-type access → port access vlan 10",
        "check": lambda: 10 in DEV["vlans"] and DEV["interfaces"]["GigabitEthernet0/0"]["vlan"] == 10,
    },
    {
        "id": "trunk",
        "title": "02 Trunk 放行多个 VLAN",
        "goal": "把 GigabitEthernet0/1 配成 trunk，允许 VLAN 10 和 20 通过。",
        "hint": "interface GigabitEthernet0/1 → port link-type trunk → port trunk permit vlan 10 20",
        "check": lambda: DEV["interfaces"]["GigabitEthernet0/1"]["link_type"] == "trunk"
        and {10, 20}.issubset(set(DEV["interfaces"]["GigabitEthernet0/1"]["trunk_vlans"])),
    },
    {
        "id": "ip",
        "title": "03 接口地址",
        "goal": "给 GigabitEthernet0/0 配 192.168.10.1/24 并启用（undo shutdown）。",
        "hint": "interface GigabitEthernet0/0 → ip address 192.168.10.1 24 → undo shutdown",
        "check": lambda: DEV["interfaces"]["GigabitEthernet0/0"]["ip"] == "192.168.10.1"
        and DEV["interfaces"]["GigabitEthernet0/0"]["prefix"] == 24,
    },
    {
        "id": "acl-basic",
        "title": "04 基本 ACL：只放行一个网段",
        "goal": "用基本 ACL 2000 只允许 192.168.10.0/24 通过，其他全部拒绝；应用到 GigabitEthernet0/0 inbound。",
        "hint": "acl basic 2000 → rule 5 permit source 192.168.10.0 0.0.0.255 → rule 10 deny → quit → interface GigabitEthernet0/0 → packet-filter 2000 inbound",
        "check": lambda: _acl_applied(2000)
        and acl_match(2000, "192.168.10.5", "8.8.8.8", 80) == "permit"
        and acl_match(2000, "192.168.20.5", "8.8.8.8", 80) == "deny",
    },
    {
        "id": "acl-adv",
        "title": "05 高级 ACL：只封 80 端口",
        "goal": "用高级 ACL 3000 拒绝 10.1.1.0/24 访问任意地址的 80 端口，其他流量放行；应用到 GigabitEthernet0/0 inbound。",
        "hint": "acl advanced 3000 → rule 5 deny tcp source 10.1.1.0 0.0.0.255 destination-port eq 80 → rule 10 permit → quit → packet-filter 3000 inbound",
        "check": lambda: _acl_applied(3000)
        and acl_match(3000, "10.1.1.5", "192.168.10.1", 80) == "deny"
        and acl_match(3000, "10.1.1.5", "192.168.10.1", 443) == "permit"
        and acl_match(3000, "10.1.2.5", "192.168.10.1", 80) == "permit",
    },
    {
        "id": "acl-wildcard",
        "title": "06 通配符掩码",
        "goal": "用 ACL 3001：只允许 192.168.10.0/26 访问 443 端口，其余一律拒绝；应用到 GigabitEthernet0/0 inbound。",
        "hint": "192.168.10.0/26 的通配符是 0.0.0.63。先 permit 这个网段到 443，再 deny 全部。",
        "check": lambda: _acl_applied(3001)
        and acl_match(3001, "192.168.10.10", "8.8.8.8", 443) == "permit"
        and acl_match(3001, "192.168.10.70", "8.8.8.8", 443) == "deny"
        and acl_match(3001, "192.168.10.10", "8.8.8.8", 80) == "deny",
    },
    {
        "id": "stp",
        "title": "07 STP 模式与优先级",
        "goal": "把生成树模式改成 rstp，并把桥优先级设为 4096（让它成为根桥）。",
        "hint": "system-view → stp mode rstp → stp priority 4096",
        "check": lambda: DEV["stp"].get("mode") == "rstp" and DEV["stp"].get("priority") == 4096,
    },
    {
        "id": "vrrp",
        "title": "08 VRRP 虚拟网关",
        "goal": "在 GigabitEthernet0/0 上配置 VRRP：vrid 1，虚拟 IP 192.168.10.254，优先级 120。",
        "hint": "interface GigabitEthernet0/0 → vrrp vrid 1 virtual-ip 192.168.10.254 → vrrp vrid 1 priority 120",
        "check": lambda: DEV["interfaces"]["GigabitEthernet0/0"]["vrrp"].get("1", {}).get("virtual_ip") == "192.168.10.254"
        and DEV["interfaces"]["GigabitEthernet0/0"]["vrrp"].get("1", {}).get("priority") == 120,
    },
    {
        "id": "ospf",
        "title": "09 OSPF 基础",
        "goal": "启动 OSPF 进程 1，router-id 1.1.1.1，在区域 0 宣告 192.168.10.0/24。",
        "hint": "ospf 1 router-id 1.1.1.1 → area 0 → network 192.168.10.0 0.0.0.255",
        "check": lambda: DEV["ospf"].get("pid") == "1"
        and DEV["ospf"].get("router_id") == "1.1.1.1"
        and any("192.168.10.0/24" == n for n in DEV["ospf"]["areas"].get("0", [])),
    },
    {
        "id": "bgp",
        "title": "10 BGP 邻居与宣告",
        "goal": "启动 BGP 100，router-id 1.1.1.1，与 10.0.0.2 建立 as-number 200 的邻居，并宣告 192.168.10.0/24。",
        "hint": "bgp 100 → router-id 1.1.1.1 → peer 10.0.0.2 as-number 200 → network 192.168.10.0 24",
        "check": lambda: DEV["bgp"].get("as") == "100"
        and any(p["ip"] == "10.0.0.2" and p["as"] == "200" for p in DEV["bgp"]["peers"])
        and "192.168.10.0/24" in DEV["bgp"]["networks"],
    },
]

ACL_NOTES = [
    ("编号段", "基本 2000-2999 只看源；高级 3000-3999 可看源/目的/协议/端口；二层 4000-4999；自定义 5000+"),
    ("通配符", "0 表示必须匹配，1 表示忽略。0.0.0.255 = 整个 /24；0.0.0.63 = /26"),
    ("匹配顺序", "按 rule id 从小到大，命中即停；所以「放行个别、拒绝全部」必须把小范围规则放在前面"),
    ("默认动作", "没有任何规则命中时默认放行。所以「只允许 A」的写法必须先 permit A 再 deny 全部"),
    ("应用位置", "packet-filter <acl> inbound/outbound 挂在接口上；方向不同，过滤的流量不同"),
    ("常见错", "只写了 deny 没写 permit 全部 → 其他流量反而被放行；ACL 建了但没挂到接口 → 完全不生效"),
]


# ------------------------------------------------------------------ 页面


def _page(req, transcript="", mode="user"):
    status = []
    done = 0
    for t in TASKS:
        try:
            ok = bool(t["check"]())
        except Exception:
            ok = False
        done += 1 if ok else 0
        status.append(
            f'<div class="card {"win" if ok else ""}">'
            f'<h3>{"✓ " if ok else ""}{h(t["title"])}</h3>'
            f'<p>{h(t["goal"])}</p>'
            f'<details><summary>提示</summary><pre class="out">{h(t["hint"])}</pre></details></div>'
        )
    acl_rows = "".join(
        f'<tr><td style="width:90px;color:var(--muted)">{h(k)}</td><td>{h(v)}</td></tr>' for k, v in ACL_NOTES
    )
    term = f'<pre class="out">{h(transcript)}</pre>' if transcript else ""
    inner = f"""
<h2>华三命令练习</h2>
<p class="lede">Comware 风格命令，配置写进内存设备；判定看设备状态与报文模拟，不看命令字符串，所以同一目标多种写法都能过。</p>
<div class="card">
  <p class="muted">已完成 {done} / {len(TASKS)}　·　模拟设备：{h(DEV['sysname'])}　·　提示符 {h(_prompt(mode))}</p>
  <form method="post" action="/h3c/exec">
    <label class="muted">命令（可多行，一次一条）
      <textarea class="r-input" name="cmd" rows="6" placeholder="system-view&#10;acl basic 2000&#10;rule 5 permit source 192.168.10.0 0.0.0.255&#10;quit"></textarea>
    </label>
    <input type="hidden" name="mode" value="{h(mode)}">
    <button type="submit">执行</button>
    <button type="submit" formaction="/h3c/reset" formmethod="post" style="background:#1c2029;color:#e6e9ef;border:1px solid #262c36">重置设备</button>
  </form>
  {term}
</div>
<div class="card"><h3>ACL 要点（考试和面试都问这几条）</h3><table>{acl_rows}</table></div>
<h3 style="margin-top:18px">任务</h3>
{''.join(status)}
<p class="muted"><a href="/proto">← 回协议区</a>　<a href="/">回目录</a></p>"""
    return Resp(200, layout(req, inner))


route("GET", r"/h3c", lambda req: _page(req, req.sess.get("h3c_out", ""), req.sess.get("h3c_mode", "user")))
route("POST", r"/h3c/exec", lambda req: _exec(req))
route("POST", r"/h3c/reset", lambda req: _reset(req))


def _exec(req):
    mode = req.f("mode") or "user"
    out, new_mode = execute(req.f("cmd"), mode)
    text = "\n".join([_prompt(mode)] + out)
    req.sess["h3c_out"] = text
    req.sess["h3c_mode"] = new_mode
    return _page(req, text, new_mode)


def _reset(req):
    reset_dev()
    req.sess.pop("h3c_out", None)
    req.sess["h3c_mode"] = "user"
    return _page(req, "<H3C> 设备已重置为出厂空配置。", "user")
