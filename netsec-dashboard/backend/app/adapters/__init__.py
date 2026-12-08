from __future__ import annotations

import time

from app.adapters.base import Adapter, ToolStatus
from app.adapters.greenbone_tool import GreenboneAdapter
from app.adapters.nessus_tool import NessusAdapter
from app.adapters.netdiscover_tool import NetdiscoverAdapter
from app.adapters.nmap_tool import NmapAdapter
from app.adapters.nvd_tool import NvdAdapter
from app.adapters.oscap_tool import OscapAdapter
from app.adapters.tshark_tool import TsharkAdapter

ADAPTERS: tuple[Adapter, ...] = (
    NmapAdapter(),
    NetdiscoverAdapter(),
    TsharkAdapter(),
    GreenboneAdapter(),
    NessusAdapter(),
    NvdAdapter(),
    OscapAdapter(),
)

_CACHE: dict[str, object] = {"at": 0.0, "value": None}


def get_adapter(name: str) -> Adapter:
    for adapter in ADAPTERS:
        if adapter.name == name:
            return adapter
    raise KeyError(name)


def tool_statuses(force: bool = False) -> list[ToolStatus]:
    now = time.monotonic()
    cached = _CACHE["value"]
    if not force and isinstance(cached, list) and now - float(_CACHE["at"]) < 20:
        return cached
    value = [adapter.status() for adapter in ADAPTERS]
    _CACHE["at"] = now
    _CACHE["value"] = value
    return value
