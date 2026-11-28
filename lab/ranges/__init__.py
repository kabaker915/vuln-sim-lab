"""实训区：三套可整站浏览的仿真资产。"""

from . import base, hospital, office, shop  # noqa: F401
from .base import SITES, dispatch, found_set, home, mark, progress

__all__ = ["SITES", "dispatch", "home", "mark", "progress", "found_set"]
