"""启动入口：python run.py"""

import sys

from lab import CATS, LEVELS, PORT
from lab.core import serve

if __name__ == "__main__":
    total = len(LEVELS)
    expect = sum(len(c["levels"]) for c in CATS)
    if total != 53 or expect != 53:
        print(f"[warn] 关卡数量异常：注册 {total}，挂到分类 {expect}，应为 53。")
    try:
        serve()
    except KeyboardInterrupt:
        print("\n已停止。")
        sys.exit(0)
