"""SecLab Sim —— 本地仿真靶场

17 类漏洞 / 53 关。所有危险动作都是内存模拟，不执行真实系统命令、不发起真实网络请求。
"""

from .core import CATS, HOST, LEVELS, PORT, STATE, cat

for _cid, _name in [
    ("SQL", "SQL 注入"),
    ("XSS", "XSS 跨站脚本"),
    ("CSRF", "CSRF 跨站请求伪造"),
    ("AUTHZ", "越权访问"),
    ("LEAK", "敏感信息泄露"),
    ("LOGIC", "业务逻辑漏洞"),
    ("UPL", "文件上传漏洞"),
    ("CMD", "命令注入"),
    ("LFI", "文件包含与任意文件读取"),
    ("SSRF", "SSRF 服务端请求伪造"),
    ("DES", "反序列化漏洞"),
    ("XXE", "XXE 实体注入"),
    ("SSTI", "服务端模板注入"),
    ("REDIR", "开放重定向"),
    ("JWT", "会话与 JWT"),
    ("WEAK", "弱口令"),
    ("RACE", "竞态条件"),
]:
    cat(_cid, _name)

from . import levels_auth, levels_browser, levels_business, levels_file  # noqa: E402
from . import guide, h3c, levels_injection, levels_server, proto, review  # noqa: E402

__all__ = ["CATS", "LEVELS", "STATE", "HOST", "PORT"]
