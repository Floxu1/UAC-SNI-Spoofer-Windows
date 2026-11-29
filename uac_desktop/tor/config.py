"""torrc builder with Portable/MSI binary discovery, strict exit country, and PT proxy."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
from urllib.parse import urlsplit

from .binaries import CONJURE_EXE, LYREBIRD_EXE, OBFS4PROXY_EXE, SNOWFLAKE_EXE, TOR_EXE, find_tor_asset
from .bridges import bridge_transport, normalize_bridge_line
from .store import TorSettings, normalize_country_list


def find_tor_binary() -> Path | None:
    return find_tor_asset(TOR_EXE)


def find_pt_binary(name: str) -> Path | None:
    return find_tor_asset(name)


def find_geoip_files() -> tuple[Path | None, Path | None]:
    return find_tor_asset("geoip"), find_tor_asset("geoip6")


def _win_exec_path(path: Path) -> str:
    resolved = str(path.resolve())
    if os.name == "nt" and " " in resolved:
        buf = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(resolved, buf, len(buf)) and buf.value:
            return buf.value
        escaped = resolved.replace("\\", "\\\\")
        return f'"{escaped}"'
    return resolved


def _braced_countries(csv_text: str, *, skip: str = "") -> str:
    skip_l = str(skip or "").strip().lower()
    items = [
        tok.strip() for tok in normalize_country_list(csv_text).split(",")
        if tok.strip() and tok.strip() != skip_l
    ]
    return ",".join(f"{{{cc}}}" for cc in items)


def _upstream_proxy_directives(proxy_url: str) -> list[str]:
    raw = str(proxy_url or "").strip()
    if not raw:
        return []
    parsed = urlsplit(raw if "://" in raw else f"socks5://{raw}")
    if not parsed.hostname or not parsed.port:
        return []
    addr = f"{parsed.hostname}:{parsed.port}"
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        out = [f"Socks5Proxy {addr}"]
        if parsed.username:
            out.append(f"Socks5ProxyUsername {parsed.username}")
        if parsed.password:
            out.append(f"Socks5ProxyPassword {parsed.password}")
        return out
    if scheme in ("http", "https"):
        out = [f"HTTPSProxy {addr}"]
        if parsed.username:
            out.append(f"HTTPSProxyAuthenticator {parsed.username}:{parsed.password or ''}")
        return out
    return []


def _append_node_directives(lines: list[str], settings: TorSettings, use_bridges: bool) -> None:
    chosen_exit = settings.exit_country_code.strip().lower()
    if chosen_exit:
        lines.extend((f"ExitNodes {{{chosen_exit}}}", "StrictNodes 1"))
    if not use_bridges:
        if entry := _braced_countries(settings.entry_nodes):
            lines.append(f"EntryNodes {entry}")
        if excl := _braced_countries(settings.exclude_nodes, skip=chosen_exit):
            lines.append(f"ExcludeNodes {excl}")
    if excl_exit := _braced_countries(settings.exclude_exit_nodes, skip=chosen_exit):
        lines.append(f"ExcludeExitNodes {excl_exit}")
    if settings.reachable_80_443_only:
        lines.extend(("FascistFirewall 1", "ReachableAddresses *:80,*:443"))


def _append_bridge_directives(lines: list[str], clean_bridges: list[str]) -> None:
    lines.append("UseBridges 1")
    needed_pts = {bridge_transport(b) for b in clean_bridges}
    lyrebird = find_pt_binary(LYREBIRD_EXE) or find_pt_binary(OBFS4PROXY_EXE)
    snowflake = find_pt_binary(SNOWFLAKE_EXE) or lyrebird
    conjure = find_pt_binary(CONJURE_EXE)
    if needed_pts & {"obfs4", "webtunnel", "meek_lite", "scramblesuit"}:
        if lyrebird is None:
            raise RuntimeError(f"{LYREBIRD_EXE} is missing (required for WebTunnel/obfs4)")
        lines.append(f"ClientTransportPlugin obfs4,webtunnel,meek_lite exec {_win_exec_path(lyrebird)}")
    if "snowflake" in needed_pts:
        if snowflake is None:
            raise RuntimeError(f"{SNOWFLAKE_EXE} is missing (required for Snowflake)")
        lines.append(f"ClientTransportPlugin snowflake exec {_win_exec_path(snowflake)}")
    if "conjure" in needed_pts and conjure is not None:
        lines.append(f"ClientTransportPlugin conjure exec {_win_exec_path(conjure)}")
    lines.extend(f"Bridge {bridge}" for bridge in clean_bridges[:24])


def build_torrc(
    settings: TorSettings,
    *,
    data_dir: Path,
    cookie_path: Path,
    socks_port: int,
    http_port: int,
    control_port: int,
    dns_port: int,
    bridges: list[str],
    transport_mode: str,
    pt_proxy_port: int = 0,
) -> str:
    socks_flags = " IsolateDestAddr IsolateDestPort" if settings.isolate_streams else ""
    lines = [
        f"DataDirectory {data_dir.resolve()}",
        f"SocksPort 127.0.0.1:{int(socks_port)}{socks_flags}",
        f"HTTPTunnelPort 127.0.0.1:{int(http_port)}",
        f"ControlPort 127.0.0.1:{int(control_port)}",
        f"DNSPort 127.0.0.1:{int(dns_port)}",
        "AutomapHostsOnResolve 1",
        "VirtualAddrNetworkIPv4 10.192.0.0/10",  # NOSONAR RFC Tor virtual .onion IPv4 range
        "CookieAuthentication 1",
        f"CookieAuthFile {cookie_path.resolve()}",
        f"MaxCircuitDirtiness {int(settings.max_circuit_dirtiness)}",
        f"ClientUseIPv6 {1 if settings.use_ipv6 else 0}",
        "AvoidDiskWrites 1",
        "ClientOnly 1",
        "Log notice stdout",
    ]
    geoip, geoip6 = find_geoip_files()
    if geoip is not None:
        lines.append(f"GeoIPFile {geoip.resolve()}")
    if geoip6 is not None:
        lines.append(f"GeoIPv6File {geoip6.resolve()}")

    clean_bridges = [b for raw in bridges if (b := normalize_bridge_line(raw))]
    use_bridges = transport_mode != "direct" and bool(clean_bridges)
    _append_node_directives(lines, settings, use_bridges)

    if settings.upstream_proxy:
        lines.extend(_upstream_proxy_directives(settings.upstream_proxy))
    elif pt_proxy_port > 0:
        lines.append(f"Socks5Proxy 127.0.0.1:{int(pt_proxy_port)}")

    if use_bridges:
        _append_bridge_directives(lines, clean_bridges)
    return "\n".join(lines) + "\n"
