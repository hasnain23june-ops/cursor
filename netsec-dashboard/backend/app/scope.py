from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


class ScopeError(ValueError):
    """The target is not inside the saved authorization."""


@dataclass(frozen=True)
class ScopeItem:
    kind: str
    value: str


def classify_target(value: str) -> tuple[str, ipaddress._BaseAddress | ipaddress._BaseNetwork | str]:
    raw = value.strip()
    if (
        not raw
        or len(raw) > 253
        or any(ch.isspace() for ch in raw)
        or "%" in raw
        or "\\" in raw
        or raw.startswith("-")
    ):
        raise ValueError(f"Invalid target: {value!r}")
    if raw.count("/") > 1:
        raise ValueError(f"Invalid target: {value!r}")
    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise ValueError(
                "CIDR must be a network address such as 10.10.10.0/24, not a host with a prefix."
            ) from exc
        if network.version == 4 and network.prefixlen < 8:
            raise ValueError("IPv4 prefixes shorter than /8 are too broad for this console.")
        if network.version == 6 and network.prefixlen < 32:
            raise ValueError("IPv6 prefixes shorter than /32 are too broad for this console.")
        return "cidr", network
    try:
        return "ip", ipaddress.ip_address(raw)
    except ValueError:
        pass
    if _HOST_RE.match(raw) and any(ch.isalpha() for ch in raw):
        return "hostname", raw.lower().rstrip(".")
    raise ValueError(f"Invalid target: {value!r}")


def canonical_target(value: str) -> str:
    _kind, parsed = classify_target(value)
    return str(parsed)


def normalize_scope_value(kind: str, value: str) -> str:
    classified, parsed = classify_target(value)
    expected = {"cidr": "cidr", "host": "ip", "hostname": "hostname"}.get(kind)
    if expected is None:
        raise ValueError("Scope kind must be cidr, host, or hostname.")
    if classified != expected:
        if kind == "host":
            raise ValueError("A host entry must be a single IP address.")
        if kind == "cidr":
            raise ValueError("A CIDR entry must be a network such as 10.10.10.0/24.")
        raise ValueError("A hostname entry must be a DNS name.")
    return str(parsed)


def default_resolver(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return []
    found: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            continue
        if addr not in found:
            found.append(addr)
    return found


def _interpret(item: ScopeItem) -> tuple[str, object] | None:
    try:
        return classify_target(item.value)
    except ValueError:
        return None


def target_in_scope(
    target: str,
    items: list[ScopeItem],
    *,
    resolve: bool = True,
    resolver=default_resolver,
) -> bool:
    kind, parsed = classify_target(target)
    networks: list[ipaddress._BaseNetwork] = []
    addresses: list[ipaddress._BaseAddress] = []
    names: set[str] = set()
    for item in items:
        interpreted = _interpret(item)
        if interpreted is None:
            continue
        item_kind, item_parsed = interpreted
        if item_kind == "cidr":
            networks.append(item_parsed)  # type: ignore[arg-type]
        elif item_kind == "ip":
            addresses.append(item_parsed)  # type: ignore[arg-type]
        else:
            names.add(str(item_parsed))

    if kind == "ip":
        address = parsed  # type: ignore[assignment]
        if address in addresses:
            return True
        return any(address in network for network in networks if network.version == address.version)
    if kind == "cidr":
        network = parsed  # type: ignore[assignment]
        return any(
            network.version == allowed.version and (network == allowed or network.subnet_of(allowed))
            for allowed in networks
        )
    hostname = str(parsed)
    if hostname not in names:
        return False
    if not resolve:
        return True
    try:
        resolved = list(resolver(hostname))
    except Exception:
        resolved = []
    if not resolved:
        return True
    return all(
        target_in_scope(addr, items, resolve=False)
        for addr in resolved
    )


def assert_in_scope(
    targets: list[str],
    items: list[ScopeItem],
    *,
    resolve: bool = True,
    resolver=default_resolver,
) -> None:
    if not items:
        raise ScopeError("No authorized scope is defined. Add a CIDR or host before running this tool.")
    outside = [
        target
        for target in targets
        if not target_in_scope(target, items, resolve=resolve, resolver=resolver)
    ]
    if outside:
        raise ScopeError("Outside authorized scope: " + ", ".join(outside))
