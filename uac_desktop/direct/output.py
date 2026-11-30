from __future__ import annotations

import ctypes
import http.client
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from pathlib import Path

from ..engine import build_singbox_tun_config
from ..paths import BIN
from ..pow.tun_guard import KillOnCloseJob, effective_mtu
from ..proxy_ports import listener_pid
from .carrier import ensure_active, loopback_port
from .probe import TRACE_HOST, ProbeResult, recv_exact, trace, verify_dns, verify_https
from .store import DirectSettings, write_json

DIRECT_XRAY = BIN / "uac-direct-xray.exe"
DIRECT_MASK = BIN / "uac-direct-mask.exe"
DIRECT_NATIVE = BIN / "uac-direct.exe"
TUN_INTERFACE = "UAC-Spoofer Direct"
TUN_IPV4 = "172.20.0.1"
TUN_IPV6 = "fdfe:dcba:9877::1"
_ROUTE_TARGETS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_MASKS = {"oob": ("--oob", "0"), "record-sni": ("--tlsrec", "2+s")}


class OutputError(RuntimeError):
    pass


class TunRouteError(OutputError):
    def __init__(self, detail: str, hosts: tuple[str, ...]) -> None:
        super().__init__(detail)
        self.hosts = hosts


class OwnedHelper:
    def __init__(self, command: Sequence[str | Path], directory: Path, tag: str,
                 log: Callable[[str], None], env: dict | None = None) -> None:
        self._job = KillOnCloseJob()
        self.last_line = ""
        try:
            self.process = subprocess.Popen(
                [str(part) for part in command], cwd=directory, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace", text=True, creationflags=_NO_WINDOW,
            )
        except OSError as error:
            self._job.close()
            raise OutputError(f"Could not start {tag}: {error}") from error
        self._job.assign(self.process)

        def read() -> None:
            with self.process.stdout as stream:
                for line in stream:
                    self.last_line = line.rstrip()
                    log(f"Direct {tag}: {self.last_line}")

        self._reader = threading.Thread(target=read, name=f"direct-{tag}-log", daemon=True)
        self._reader.start()

    def running(self) -> bool:
        return self.process.poll() is None

    def wait_listener(self, port: int, cancel: threading.Event, *, socks: bool, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while self.running():
            ensure_active(cancel)
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.08) as sock:
                    if socks:
                        sock.sendall(b"\x05\x01\x00")
                        if recv_exact(sock, 2) != b"\x05\x00":
                            raise OSError("SOCKS authentication rejected")
                if listener_pid(port) == self.process.pid and self.running():
                    return
            except OSError:
                pass
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            cancel.wait(min(0.02, remaining))
        if not self.running():
            self._reader.join(timeout=1)
        raise OutputError(self.last_line or f"Direct helper did not listen on localhost:{port}")

    def close(self) -> None:
        try:
            if self.running():
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=2)
        finally:
            self._job.close()
            self._reader.join(timeout=2)


def start_masks(directory: Path, ipv6: bool, stack: ExitStack, cancel: threading.Event,
                log: Callable[[str], None]) -> dict[str, int]:
    ports = {}
    for name, options in _MASKS.items():
        ensure_active(cancel)
        port = loopback_port()
        with ExitStack() as attempt:
            try:
                args = [DIRECT_MASK, "--ip", "127.0.0.1", "--port", str(port), "--no-udp", "--no-domain"]
                if not ipv6:
                    args.append("--no-ipv6")
                helper = OwnedHelper([*args, *options], directory, name, log)
                attempt.callback(helper.close)
                helper.wait_listener(port, cancel, socks=True, timeout=0.4)
            except OutputError as error:
                log(f"Direct {name} unavailable: {error}")
                continue
            ports[name] = port
            stack.enter_context(attempt.pop_all())
    return ports


def start_xray(directory: Path, config: dict, socks_port: int, http_port: int,
               cancel: threading.Event, log: Callable[[str], None]) -> OwnedHelper:
    path = directory / "xray.json"
    write_json(path, config)
    runner = OwnedHelper([DIRECT_XRAY, "run", "-config", path], directory, "Xray", log,
                         {**os.environ, "XRAY_LOCATION_ASSET": str(BIN)})
    try:
        runner.wait_listener(socks_port, cancel, socks=True, timeout=8)
        if http_port:
            runner.wait_listener(http_port, cancel, socks=False, timeout=3)
        return runner
    except BaseException:
        runner.close()
        raise


def build_tun_config(settings: DirectSettings, socks_port: int, dns_server: str,
                     mtu: int, routing_mode: str, processes: Sequence[str], stack: str, *, privacy=None,
                     proxy_port: int = 0, route_hosts: Sequence[str] = ()) -> dict:
    helper_names = [DIRECT_XRAY.name, DIRECT_MASK.name, DIRECT_NATIVE.name, "uac-psiphon.exe"]
    cfg = build_singbox_tun_config(socks_port=socks_port, helper_processes=helper_names)
    cfg["inbounds"][0].update(interface_name=TUN_INTERFACE, mtu=mtu, stack=stack, strict_route=True,
                              address=[f"{TUN_IPV4}/30", f"{TUN_IPV6}/126"])
    # Two IPv4 halves take precedence over an uplink's competing /0,
    # while retaining more-specific LAN routes and the physical default.
    # Keep host routes only for the verification endpoints and session repairs.
    ipv4_hosts = (*_ROUTE_TARGETS, *(str(ipaddress.IPv4Address(ip)) for ip in route_hosts))
    cfg["inbounds"][0]["route_address"] = [
        "0.0.0.0/1", "128.0.0.0/1", "::/0", *(f"{ip}/32" for ip in dict.fromkeys(ipv4_hosts)),
    ]
    cfg["dns"]["servers"][0]["server"] = dns_server
    cfg["dns"]["strategy"] = "prefer_ipv4" if settings.ipv6 else "ipv4_only"
    rules = cfg["route"]["rules"]
    # The selected app routing policy applies before DNS hijack, like VpnService app exclusions.
    split = []
    protected = {name.lower() for name in [*helper_names, "sing-box.exe", Path(sys.executable).name]}
    names = list(dict.fromkeys(Path(process).name for process in processes if Path(process).name.lower() not in protected))
    if routing_mode == "bypass" and names:
        split.append({"process_name": names, "action": "route", "outbound": "direct"})
    elif routing_mode == "only":
        allowed = [*names, Path(sys.executable).name]
        split.append({"process_name": allowed, "invert": True, "action": "route", "outbound": "direct"})
    rules[2:2] = split
    if privacy is not None:
        from ..pow.routing import apply_tun_filters

        apply_tun_filters(cfg, privacy, ipv6_block=not settings.ipv6, quic_block=settings.block_quic)
    elif not settings.ipv6:
        rules.append({"ip_version": 6, "action": "reject"})
    if privacy is None and settings.block_quic:
        rules.append({"network": "udp", "port": 443, "action": "reject"})
    if proxy_port:
        from ..pow.routing import add_tun_proxy_listener

        add_tun_proxy_listener(cfg, proxy_port, dns_sinkhole=bool(privacy and privacy.dns_sinkhole),
                               ipv6_block=not settings.ipv6 or bool(privacy and privacy.ipv6_block))
    return cfg


def require_admin() -> None:
    if sys.platform != "win32" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise OutputError("Direct VPN requires Administrator access")


def _tun_interface_index() -> tuple[int | None, int]:
    iphlp = ctypes.windll.iphlpapi
    luid = ctypes.c_uint64()
    expected = ctypes.c_uint32()
    error = (iphlp.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(TUN_INTERFACE), ctypes.byref(luid))
             or iphlp.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(expected)))
    return (expected.value if not error else None), error


def _best_interface(address: str) -> tuple[int | None, int]:
    index = ctypes.c_uint32()
    destination = ctypes.c_uint32(int.from_bytes(socket.inet_aton(address), sys.byteorder))
    code = ctypes.windll.iphlpapi.GetBestInterface(destination, ctypes.byref(index))
    return (index.value if not code else None), code


def _route_detail(address: str, index: int | None, code: int) -> str:
    iphlp = ctypes.windll.iphlpapi
    luid = ctypes.c_uint64()
    alias = ctypes.create_unicode_buffer(257)
    if index is not None and iphlp.ConvertInterfaceIndexToLuid(index, ctypes.byref(luid)) == 0:
        iphlp.ConvertInterfaceLuidToAlias(ctypes.byref(luid), alias, len(alias))
    return f"{address}: ifIndex={index} alias={alias.value or '?'} code={code}"


def _require_tun_destination(address: str) -> None:
    expected, _ = _tun_interface_index()
    index, code = _best_interface(address)
    if expected is None or index != expected:
        raise TunRouteError(f"Direct TUN does not own the HTTPS route to {_route_detail(address, index, code)}"
                            f" (expected ifIndex={expected})", (address,) if ipaddress.IPv4Address(address).is_global else ())


def _require_tun_trace_routes() -> None:
    addresses = dict.fromkeys(info[4][0] for info in socket.getaddrinfo(
        TRACE_HOST, 443, socket.AF_INET, socket.SOCK_STREAM
    ))
    conflicts = []
    details = []
    for address in addresses:
        try:
            _require_tun_destination(address)
        except TunRouteError as error:
            conflicts.extend(error.hosts)
            details.append(str(error))
    if details:
        raise TunRouteError("; ".join(details), tuple(conflicts))


def _tun_routes(*, diagnose: bool = False) -> ProbeResult:
    """Check Windows' route table without opening a socket through the kill switch."""
    if sys.platform != "win32":
        return ProbeResult(False, "Windows TUN routes unavailable")
    expected_index, error = _tun_interface_index()
    routes = [(address, *_best_interface(address)) for address in _ROUTE_TARGETS]
    ok = expected_index is not None and all(index == expected_index for _, index, _ in routes)
    if ok and not diagnose:
        return ProbeResult(True, f"TUN interface {TUN_INTERFACE} (ifIndex={expected_index})")
    details = [_route_detail(*route) for route in routes]
    adapter = f"ifIndex={expected_index}" if expected_index is not None else f"error={error}"
    return ProbeResult(ok, f"{TUN_INTERFACE} {adapter}; " + "; ".join(details))


def _udp_route_source() -> str:
    """Legacy probe, reported on timeouts for comparison with the route table."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("1.1.1.1", 443))
            return sock.getsockname()[0]
    except OSError as error:
        return str(error)


def verify_tun(socks_port: int, dns_server: str, chained: bool, cancel: threading.Event) -> ProbeResult:
    ensure_active(cancel)
    route = _tun_routes()
    if not route.ok:
        return ProbeResult(False, route.detail, route_mismatch=True)
    dns = verify_dns(0, dns_server, expected_source=TUN_IPV4)
    ensure_active(cancel)
    if not dns.ok:
        return dns
    if not chained:
        https = ProbeResult(False, "No Direct TUN HTTPS response")
        for url in ("https://www.cloudflare.com/cdn-cgi/trace", "https://www.google.com/robots.txt"):
            ensure_active(cancel)
            https = verify_https(url, 0, expected_source=TUN_IPV4)
            if https.ok:
                break
        return https
    try:
        # The socket's local address may differ from the selected TUN interface.
        # Check the exact destination's route and independently confirm the exit IP.
        _require_tun_trace_routes()
        routed = trace(0, check_destination=_require_tun_destination).get("ip")
        ensure_active(cancel)
        reference = trace(socks_port).get("ip")
        if not routed or routed != reference:
            return ProbeResult(False, "Windows TUN traffic did not use the Direct SOCKS exit")
    except TunRouteError as error:
        return ProbeResult(False, str(error), route_mismatch=True, route_hosts=error.hosts)
    except (OSError, http.client.HTTPException) as error:
        return ProbeResult(False, f"Direct TUN exit could not be verified: {error}")
    return ProbeResult(True, f"TUN DNS and HTTPS verified: {dns.detail}")


def start_tun(directory: Path, settings: DirectSettings, socks_port: int, dns_server: str,
              routing_mode: str, processes: Sequence[str], mtu: int, uplink_mtu: int,
              cancel: threading.Event, log: Callable[[str], None], allow_tunnel: Callable[[bool], None],
              *, privacy=None, proxy_port: int = 0, route_hosts: Sequence[str] = ()) -> OwnedHelper:
    require_admin()
    size = effective_mtu(mtu, uplink_mtu)
    binary = BIN / "sing-box.exe"
    path = directory / "tun.json"
    last_error = ""
    for kind, mtu in (("mixed", size), ("gvisor", min(size, 1280)), ("system", min(size, 1280))):
        ensure_active(cancel)
        config = build_tun_config(settings, socks_port, dns_server, mtu, routing_mode, processes, kind,
                                  privacy=privacy, proxy_port=proxy_port, route_hosts=route_hosts)
        write_json(path, config)
        runner = OwnedHelper([binary, "run", "-c", path], directory, "TUN", log)
        established = False
        try:
            deadline = time.monotonic() + 8
            while runner.running() and time.monotonic() < deadline:
                ensure_active(cancel)
                route = _tun_routes()
                if route.ok:
                    if proxy_port:
                        runner.wait_listener(proxy_port, cancel, socks=False, timeout=3)
                    allow_tunnel(True)
                    established = True
                    log(f"Direct TUN routes established: {route.detail}")
                    return runner
                cancel.wait(0.2)
            if not runner.running():
                runner._reader.join(timeout=1)
            last_error = (runner.last_line if not runner.running() and runner.last_line else
                          f"Direct TUN route startup timed out ({_tun_routes(diagnose=True).detail}; "
                          f"UDP 1.1.1.1 source={_udp_route_source()})")
            log(f"Direct TUN {kind}/{mtu} failed: {last_error}")
        finally:
            if not established:
                runner.close()
    raise OutputError(f"Direct VPN could not establish a TUN route: {last_error}")
