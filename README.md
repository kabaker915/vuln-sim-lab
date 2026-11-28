# SecLab Sim · 本地仿真靶场

17 类漏洞 / 53 关。每关都是一个能点的业务页面，**服务端判定攻击是否真的生效**，通过后发随机 flag。

纯 Python 标准库，零依赖。`python run.py` 即跑。

```
http://127.0.0.1:8099
```

---

## 为什么做这个

刷完别人的 53 关，手法会了，本质没会——换个入口就不认识。
所以这个靶场的设计目标是**逼你按数据流向思考**，而不是背 payload：

1. 每关只给业务场景和目标，不给 payload。
2. 判定看的是"攻击是否真的成立"，不是"输入里有没有某个字符串"。
3. 提示分三层：先自己试，卡住了再展开。
4. 每关结束后，配套笔记在 [security-notes](https://github.com/kabaker915/security-notes) 里有对应的六段式拆解。

---

## 关卡表

| 分类 | 关卡 | 数量 | 覆盖的判断点 |
|---|---|---|---|
| SQL 注入 | sql-1 ~ sql-5 | 5 | 登录绕过 / 数字型 UNION / LIKE 注入 / 回显藏注释 / 二次注入 |
| XSS | xss-1 ~ xss-3 | 3 | 反射 / 存储 / DOM（iframe + postMessage 判定） |
| CSRF | csrf-1 ~ csrf-3 | 3 | GET 无校验 / POST 无令牌 / 令牌不绑会话 |
| 越权访问 | authz-1 ~ authz-3 | 3 | 未授权 / 水平越权 / 垂直越权 |
| 敏感信息泄露 | leak-1 ~ leak-3 | 3 | 备份文件 / 报错堆栈 / 目录列表 |
| 业务逻辑 | logic-1 ~ logic-3 | 3 | 数量为负 / 状态跳跃 / 信任客户端价格 |
| 文件上传 | upl-1 ~ upl-3 | 3 | 黑名单不全 / 只校验 Content-Type / 替换只做一次 |
| 命令注入 | cmd-1 ~ cmd-3 | 3 | 直接拼接 / 过滤空格 / 无回显写 Web 目录 |
| 文件包含 | lfi-1 ~ lfi-3 | 3 | 路径穿越 / 过滤 ../ / 日志投毒 |
| SSRF | ssrf-1 ~ ssrf-3 | 3 | 直接可控 / 字符串黑名单 / 白名单跳转 |
| 反序列化 | des-1 ~ des-3 | 3 | 改属性 / Cookie 里的 base64 / gadget 链 |
| XXE | xxe-1 ~ xxe-3 | 3 | 读文件 / 带外 OOB / SVG 上传 |
| SSTI | ssti-1 ~ ssti-3 | 3 | 算术探针 / 关键字过滤 / 链式访问 |
| 开放重定向 | redirect-1 ~ redirect-3 | 3 | 无校验 / `//` 绕过 / 白名单子串 |
| 会话与 JWT | jwt-1 ~ jwt-3 | 3 | Cookie 权限字段 / alg=none / 弱密钥 |
| 弱口令 | weak-1 ~ weak-3 | 3 | 默认口令 / 常见字典 / 限速可绕 |
| 竞态条件 | race-1 ~ race-3 | 3 | 兑换码 / 库存超卖 / 余额重复提现 |

合计 53 关。

---

## 运行

```bash
python run.py
# 浏览器打开 http://127.0.0.1:8099
```

Python 3.10+，无第三方依赖。

跑全量自测（对 53 关逐关执行预期攻击，断言服务端判定通过）：

```bash
python selftest.py
```

期望输出：`全部通过：53 关`。

---

## 安全边界（重要）

这个靶场**故意做成可利用的**，所以边界必须写清楚：

| 项目 | 实现方式 |
|---|---|
| 命令注入 | 假 shell。只认 `ping/ls/cat/id/echo/sleep/curl` 等模拟命令，**不调用 subprocess / os.system** |
| 文件读写 | 虚拟文件系统（内存字典），**不碰真实磁盘** |
| SSRF / XXE | 虚拟主机表（`intranet.local`、`169.254.169.254` 等），**不发起真实网络请求** |
| SQL 注入 | 内存 sqlite3，数据是种子数据，**不连任何真实数据库** |
| 反序列化 | 自定义 `OBJ|...` 格式的解析器，**不使用 pickle / unserialize** |
| 上传 | 内存字典 + 后缀判定，**不落盘、不执行** |
| 监听地址 | 固定 `127.0.0.1`，不要改成 `0.0.0.0` |

flag 每轮随机（进程启动时生成），重启即换新，抄答案没有意义。

**不要把端口暴露到公网**。它虽然全是模拟，但它是一份"故意有洞"的代码，不该出现在任何能被别人访问的地方。

---

## 目录结构

```
vuln-sim-lab/
├── run.py                 启动入口
├── selftest.py            53 关全量自测
├── lab/
│   ├── core.py            HTTP 服务、路由、会话、flag 判定、页面骨架
│   ├── sim.py             六个模拟器：db / fs / shell / net / tpl / xml / jwt
│   ├── levels_injection.py  SQL(5) + 命令注入(3) + SSTI(3)
│   ├── levels_browser.py    XSS(3) + CSRF(3) + 开放重定向(3)
│   ├── levels_file.py       上传(3) + 包含(3) + 泄露(3)
│   ├── levels_server.py     SSRF(3) + XXE(3) + 反序列化(3)
│   ├── levels_auth.py       越权(3) + JWT(3) + 弱口令(3)
│   └── levels_business.py   业务逻辑(3) + 竞态(3)
```

---

## 加一关要写什么

```python
@level("SQL", "sql-6", "标题", "业务场景", "目标", "提示")
def sql6(req):
    # req.f("name") 读表单，req.q("name") 读查询串，req.c("name") 读 Cookie
    ...
    return {"body": card(...), "out": pre(...), "won": 判定结果}
```

`won=True` 时框架会自动把该关标记为通过，并把 flag 显示出来。

需要自定义路由（比如提供下载、API 回调）就用 `route("GET", r"/path/([^/]+)", handler)`。

---

## 配套笔记

每一类的"本质 / 成立条件 / 怎么发现 / 怎么验证 / 常见变形 / 修复 / 三问自测"在：

👉 https://github.com/kabaker915/security-notes

打关之前先读对应的那一页；打完再回来补"换一个场景"那一问。

---

## 免责

仅用于本机授权环境下的学习。对任何未授权目标做测试都是违法的。
