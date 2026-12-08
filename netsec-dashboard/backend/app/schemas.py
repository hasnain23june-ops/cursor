from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class ScopeIn(BaseModel):
    kind: Literal["cidr", "host", "hostname"]
    value: str = Field(min_length=1, max_length=253)
    label: str = Field(default="", max_length=200)


class JobIn(BaseModel):
    tool: Literal["nmap", "netdiscover", "tshark", "greenbone", "nessus", "nvd", "oscap"]
    action: str = Field(min_length=1, max_length=32)
    mode: Literal["live", "demo"] = "demo"
    params: dict[str, Any] = Field(default_factory=dict)


class CveLookupIn(BaseModel):
    mode: Literal["live", "demo"] = "demo"
    keyword: str = ""
    cpe: str = ""
    cve_id: str = ""
