"""Resilient Tor bridge fetcher with unpoisoned DNS, UAC OOB, Mutator vectors & Worker relays."""
from __future__ import annotations

import concurrent.futures
import gzip
import ipaddress
import json
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import quote, urlsplit

from ..pow.config import relay_urls
from .binaries import PT_CONFIG_JSON, find_tor_asset

LogFn = Callable[[str], None]

_GOOGLE_DOH_HOST = "dns.google"
_CF_DOH_HOST = "cloudflare-dns.com"

MOAT_BUILTIN_URL = "https://bridges.torproject.org/moat/circumvention/builtin"
MOAT_SETTINGS_URL = "https://bridges.torproject.org/moat/circumvention/settings"
BRIDGEDB_URL = "https://bridges.torproject.org/bridges?transport={transport}"

OFFICIAL_BRIDGE_LISTS = {
    "webtunnel": (
        "https://cdn.jsdelivr.net/gh/torproject/tor-browser-build@main/projects/common/bridges_list.webtunnel.txt",
        "https://raw.githubusercontent.com/torproject/tor-browser-build/main/projects/common/bridges_list.webtunnel.txt",
        "https://gitlab.torproject.org/tpo/applications/tor-browser-build/-/raw/main/projects/common/bridges_list.webtunnel.txt",
    ),
    "obfs4": (
        "https://cdn.jsdelivr.net/gh/torproject/tor-browser-build@main/projects/common/bridges_list.obfs4.txt",
        "https://raw.githubusercontent.com/torproject/tor-browser-build/main/projects/common/bridges_list.obfs4.txt",
        "https://gitlab.torproject.org/tpo/applications/tor-browser-build/-/raw/main/projects/common/bridges_list.obfs4.txt",
    ),
    "snowflake": (
        "https://cdn.jsdelivr.net/gh/torproject/tor-browser-build@main/projects/common/bridges_list.snowflake.txt",
        "https://raw.githubusercontent.com/torproject/tor-browser-build/main/projects/common/bridges_list.snowflake.txt",
        "https://gitlab.torproject.org/tpo/applications/tor-browser-build/-/raw/main/projects/common/bridges_list.snowflake.txt",
    ),
}

DEFAULT_SNOWFLAKE_BRIDGES = (
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "url=https://1098762253.rsc.cdn77.org/ "
    "fronts=www.cdn77.com,www.phpmyadmin.net "
    "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,"
    "stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,"
    "stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 "
    "utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA "
    "fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA "
    "url=https://1098762253.rsc.cdn77.org/ "
    "fronts=www.cdn77.com,www.phpmyadmin.net "
    "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,"
    "stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,"
    "stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 "
    "utls-imitate=hellorandomizedalpn",
)

_POISON_NETS = (
    ipaddress.ip_network("10.10.34.0/24"),  # NOSONAR ISP sinkhole range
    ipaddress.ip_network("10.0.0.0/8"),  # NOSONAR RFC1918 private block
    ipaddress.ip_network("127.0.0.0/8"),  # NOSONAR loopback block
)
_DOH_ENDPOINTS = (
    ("8.8.8.8", "/resolve", _GOOGLE_DOH_HOST),  # NOSONAR public Google DoH
    ("8.8.4.4", "/resolve", _GOOGLE_DOH_HOST),  # NOSONAR public Google DoH
    ("1.1.1.1", "/dns-query", _CF_DOH_HOST),  # NOSONAR public Cloudflare DoH
    ("1.0.0.1", "/dns-query", _CF_DOH_HOST),  # NOSONAR public Cloudflare DoH
)
_ALT_UDP_DNS = (
    ("208.67.222.222", 5353),  # NOSONAR OpenDNS alternate port
    ("9.9.9.9", 9953),  # NOSONAR Quad9 alternate port
    ("8.8.8.8", 53),  # NOSONAR Google public DNS
)
_DOT_AND_TCP_DNS = (
    ("8.8.8.8", 853, True, _GOOGLE_DOH_HOST),  # NOSONAR Google DoT
    ("1.1.1.1", 853, True, _CF_DOH_HOST),  # NOSONAR Cloudflare DoT
    ("8.8.8.8", 53, False, ""),  # NOSONAR Google TCP DNS
    ("1.1.1.1", 53, False, ""),  # NOSONAR Cloudflare TCP DNS
)
_SILENT_METHODS = (
    "mutator_vec26_fastpath_oob",
    "mutator_vec24_rfc_4rec",
    "mutator_vec15_oob_stride",
    "mutator_vec01_oob_400",
    "uac_disoob_byte0_ttl1",
    "uac_oob_insni5_ttl1",
    "mutator_vec21_phantom_oob",
    "direct",
)
_BRIDGE_LINE_RE = re.compile(
    r"^(?:bridge\s+)?(webtunnel|obfs4|snowflake|meek_lite|conjure)\s+\S+:\d+\s+[0-9a-f]{40}\b.*$",
    re.IGNORECASE,
)
_DNS_MEM_CACHE: dict[str, tuple[float, list[str]]] = {}
_DNS_LOCK = threading.Lock()


@dataclass(frozen=True)
class BridgeFetchResult:
    bridges: tuple[str, ...] = ()
    transport: str = ""
    method: str = ""
    source: str = ""
    detail: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.bridges)


def _rand_range(low: int, high: int) -> int:
    return low + secrets.randbelow(high - low + 1)


def normalize_bridge_line(raw: str) -> str:
    line = " ".join(str(raw or "").strip().split())
    if not line or line.startswith("#"):
        return ""
    if line.lower().startswith("bridge "):
        line = line[7:].strip()
    return line if _BRIDGE_LINE_RE.match(line) else ""


def bridge_transport(line: str) -> str:
    clean = normalize_bridge_line(line)
    return clean.split(" ", 1)[0].lower() if clean else ""


def bridge_endpoint(line: str) -> tuple[str, int] | None:
    clean = normalize_bridge_line(line)
    parts = clean.split() if clean else []
    if len(parts) < 2:
        return None
    addr = parts[1]
    host, _, port_s = addr[1:].partition("]:") if addr.startswith("[") else addr.rpartition(":")
    try:
        port = int(port_s)
        return (host, port) if (host and 1 <= port <= 65535) else None
    except ValueError:
        return None


def extract_bridges_from_text(text: str, wanted_transport: str = "") -> list[str]:
    wanted = str(wanted_transport or "").strip().lower()
    cleaned = re.sub(r"<[^>]+>", "\n", str(text or ""))
    cleaned = cleaned.replace("&amp;", "&").replace("&#x2F;", "/").replace("&quot;", '"')
    out: list[str] = []
    seen: set[str] = set()
    for raw in cleaned.splitlines():
        line = normalize_bridge_line(raw)
        if not line or (wanted and bridge_transport(line) != wanted) or line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def summarize_bridge_counts(lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for raw in lines:
        tr = bridge_transport(raw)
        if tr:
            counts[tr] = counts.get(tr, 0) + 1
    return counts


# =====================================================================
# Parallel unpoisoned DNS resolver
# =====================================================================

def _is_valid_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    if addr.version != 4 or any(addr in net for net in _POISON_NETS):
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved)


def _extract_doh_a_records(body: bytes) -> list[str]:
    doc = json.loads(body.decode("utf-8", errors="replace"))
    ips: list[str] = []
    for item in doc.get("Answer") or []:
        if not isinstance(item, dict) or int(item.get("type", 0) or 0) != 1:
            continue
        ip_s = str(item.get("data", "")).strip()
        if _is_valid_public_ipv4(ip_s) and ip_s not in ips:
            ips.append(ip_s)
    return ips


def _doh_json_by_ip(host: str, resolver_ip: str, path: str, sni: str, timeout: float = 2.5) -> list[str]:
    sock = None
    try:
        sock = socket.create_connection((resolver_ip, 443), timeout=timeout)
        sock.settimeout(timeout)
        with ssl.create_default_context().wrap_socket(sock, server_hostname=sni) as tls:
            sock = None
            req = (
                f"GET {path}?name={quote(host)}&type=A HTTP/1.1\r\n"
                f"Host: {sni}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            tls.sendall(req)
            buf = bytearray()
            while len(buf) < 65536 and (chunk := tls.recv(4096)):
                buf.extend(chunk)
        hdr, sep, body = bytes(buf).partition(b"\r\n\r\n")
        if not sep:
            return []
        if b"transfer-encoding: chunked" in hdr.lower():
            body = _decode_chunked(body)
        return _extract_doh_a_records(body)
    except Exception:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _dns_wire_query(host: str) -> tuple[int, bytes]:
    tx = _rand_range(1, 65535)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.rstrip(".").split(".")) + b"\x00"
    return tx, struct.pack("!HHHHHH", tx, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, pos: int) -> int:
    while pos < len(packet) and packet[pos] != 0:
        if (packet[pos] & 0xC0) == 0xC0:
            return pos + 2
        pos += 1 + packet[pos]
    return pos + 1


def _dns_wire_extract_a(packet: bytes, expected_tx: int) -> list[str]:
    if len(packet) < 12:
        return []
    tx, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if tx != expected_tx or (flags & 0x000F) != 0 or an == 0:
        return []
    pos = 12
    for _ in range(qd):
        pos = _skip_dns_name(packet, pos) + 4
    ips: list[str] = []
    for _ in range(an):
        pos = _skip_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4 and pos + 4 <= len(packet):
            ip_s = socket.inet_ntoa(packet[pos:pos + 4])
            if _is_valid_public_ipv4(ip_s) and ip_s not in ips:
                ips.append(ip_s)
        pos += rdlen
    return ips


def _udp_dns_port(host: str, server: str, port: int, timeout: float = 2.0) -> list[str]:
    tx, wire = _dns_wire_query(host)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(wire, (server, port))
            reply, _ = s.recvfrom(4096)
            return _dns_wire_extract_a(reply, tx)
    except OSError:
        return []


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    out = bytearray()
    while len(out) < count:
        chunk = sock.recv(count - len(out))
        if not chunk:
            raise OSError("EOF")
        out.extend(chunk)
    return bytes(out)


def _tcp_or_dot_dns(host: str, server: str, port: int, *, use_tls: bool, sni: str, timeout: float) -> list[str]:
    tx, wire = _dns_wire_query(host)
    sock = None
    try:
        sock = socket.create_connection((server, port), timeout=timeout)
        sock.settimeout(timeout)
        conn = ssl.create_default_context().wrap_socket(sock, server_hostname=sni or server) if use_tls else sock
        sock = None
        with conn:
            conn.sendall(struct.pack("!H", len(wire)) + wire)
            size = struct.unpack("!H", _recv_exact(conn, 2))[0]
            if not 12 <= size <= 4096:
                return []
            return _dns_wire_extract_a(_recv_exact(conn, size), tx)
    except Exception:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _race_dns_probes(probes: list[Callable[[], list[str]]], timeout: float) -> list[str]:
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(probes), thread_name_prefix="tor-dns")
    try:
        pending = {pool.submit(fn) for fn in probes}
        deadline = time.monotonic() + timeout
        while pending and time.monotonic() < deadline:
            done, pending = concurrent.futures.wait(
                pending,
                timeout=max(0.05, deadline - time.monotonic()),
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for fut in done:
                ips = fut.result() if fut.exception() is None else []
                if ips:
                    return list(dict.fromkeys(ips))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return []


def _os_resolve_public_ipv4(host: str) -> list[str]:
    found: list[str] = []
    try:
        for _fam, _k, _pr, _cn, sa in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM):
            if _is_valid_public_ipv4(sa[0]) and sa[0] not in found:
                found.append(sa[0])
    except OSError:
        pass
    return found


def resolve_unpoisoned_ipv4(
    host: str,
    timeout: float = 3.2,
    *,
    disk_cache: dict[str, list[str]] | None = None,
    save_cache: Callable[[str, list[str]], None] | None = None,
) -> list[str]:
    host = str(host or "").strip().lower()
    if not host:
        return []
    try:
        addr = ipaddress.ip_address(host)
        return [str(addr)] if addr.version == 4 else []
    except ValueError:
        pass

    with _DNS_LOCK:
        cached = _DNS_MEM_CACHE.get(host)
        if cached and time.monotonic() - cached[0] < 600:
            return list(cached[1])

    probes: list[Callable[[], list[str]]] = [
        *[lambda ip=ip, p=p, s=s: _doh_json_by_ip(host, ip, p, s, timeout) for ip, p, s in _DOH_ENDPOINTS],
        *[lambda ip=ip, pt=pt: _udp_dns_port(host, ip, pt, min(2.2, timeout)) for ip, pt in _ALT_UDP_DNS],
        *[
            lambda ip=ip, pt=pt, tls=tls, s=s: _tcp_or_dot_dns(host, ip, pt, use_tls=tls, sni=s, timeout=timeout)
            for ip, pt, tls, s in _DOT_AND_TCP_DNS
        ],
    ]
    found = _race_dns_probes(probes, timeout) or _os_resolve_public_ipv4(host)
    if not found and disk_cache and host in disk_cache:
        found = [ip for ip in disk_cache[host] if _is_valid_public_ipv4(ip)]

    if found:
        with _DNS_LOCK:
            _DNS_MEM_CACHE[host] = (time.monotonic(), list(found))
        if save_cache is not None:
            try:
                save_cache(host, found)
            except Exception:
                pass
    return found


# =====================================================================
# TLS ClientHello DPI-Bypass Mutators (clean dispatch table)
# =====================================================================

def _extensions_bounds(payload: bytes) -> tuple[int, int] | None:
    n = len(payload)
    if n < 48 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        pos = 43
        pos += 1 + payload[pos]
        pos += 2 + struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 1 + payload[pos]
        ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        return pos, min(n, pos + ext_total)
    except Exception:
        return None


def _locate_sni_4tuple(payload: bytes) -> tuple[int, int, int, int] | None:
    bounds = _extensions_bounds(payload)
    if bounds is None:
        return None
    pos, limit = bounds
    while pos + 4 <= limit:
        ext_type, ext_len = struct.unpack("!HH", payload[pos:pos + 4])
        if ext_type == 0x0000 and pos + 9 <= limit:
            name_len = struct.unpack("!H", payload[pos + 7:pos + 9])[0]
            h_start = pos + 9
            h_end = min(limit, h_start + name_len)
            if h_end > h_start:
                return pos, pos + 2, h_start, h_end
        pos += 4 + ext_len
    return None


def _locate_keyshare_pivot(payload: bytes, fallback: int) -> int:
    bounds = _extensions_bounds(payload)
    if bounds is None:
        return fallback
    pos, limit = bounds
    while pos + 4 <= limit:
        ext_type, ext_len = struct.unpack("!HH", payload[pos:pos + 4])
        if ext_type in (0x0033, 0x002B, 0x000D) and pos > fallback:
            return pos
        pos += 4 + ext_len
    return fallback


def _reframe_handshake_records(
    hs_body: bytes,
    chunk_sizes: list[int],
    outer_version: int = 0x0303,
    alternating_versions: tuple[int, int] | None = None,
) -> list[bytes]:
    frames: list[bytes] = []
    pos = 0
    total = len(hs_body)
    idx = 0
    for sz in chunk_sizes:
        if pos >= total:
            break
        step = max(1, min(int(sz), total - pos))
        ver = alternating_versions[idx % len(alternating_versions)] if alternating_versions else outer_version
        frames.append(struct.pack("!BHH", 0x16, ver, step) + hs_body[pos:pos + step])
        pos += step
        idx += 1
    if pos < total:
        ver = alternating_versions[idx % len(alternating_versions)] if alternating_versions else outer_version
        frames.append(struct.pack("!BHH", 0x16, ver, total - pos) + hs_body[pos:])
    return frames


def _send_oob_segment(sock: socket.socket, segment: bytes, oob_byte: int) -> None:
    if not segment:
        return
    sock.sendall(segment)
    try:
        sock.send(bytes([oob_byte & 0xFF]), socket.MSG_OOB)
    except OSError:
        pass


def _send_ttl1_oob_byte(sock: socket.socket, byte_val: bytes) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        sock.send(byte_val, socket.MSG_OOB)
    finally:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
        except OSError:
            pass


def _tx_uac_disoob_byte0(sock: socket.socket, hello: bytes, _sni, _stride: int, _jit: int) -> None:
    _send_ttl1_oob_byte(sock, hello[0:1])
    time.sleep(0.05)
    sock.sendall(hello)


def _tx_uac_oob_insni5(sock: socket.socket, hello: bytes, sni, _stride: int, _jit: int) -> None:
    off = min(len(hello) - 1, sni[2] + min(5, max(0, (sni[3] - sni[2]) - 1))) if sni else 16
    if off > 0:
        sock.sendall(hello[:off])
    _send_ttl1_oob_byte(sock, hello[off:off + 1])
    time.sleep(0.03)
    sock.sendall(hello[off:])


def _tx_mutator_oob_stride(
    sock: socket.socket, hello: bytes, sni, stride_bytes: int, jitter_bytes: int, *, preamble: bytes = b""
) -> None:
    mutated = bytearray(hello)
    if len(mutated) >= 5 and mutated[0] == 0x16:
        mutated[1:3] = b"\x03\x04"
    urg_cut = (sni[0] + 2) if sni is not None else min(len(mutated) // 2, 52)
    full_wire = preamble + bytes(mutated)
    shifted = urg_cut + len(preamble)
    if not 0 < shifted < len(full_wire):
        sock.sendall(full_wire)
        return
    _send_oob_segment(sock, full_wire[:shifted], _rand_range(0x41, 0x5A))
    rem = full_wire[shifted:]
    jit = _rand_range(-jitter_bytes, jitter_bytes) if jitter_bytes > 0 else 0
    stride = max(120, int(stride_bytes) + jit)
    if len(rem) > stride:
        sock.sendall(rem[:stride])
        time.sleep(0.002)
        sock.sendall(rem[stride:])
    else:
        sock.sendall(rem)


def _tx_mutator_vec01(sock: socket.socket, hello: bytes, sni, stride: int, jit: int) -> None:
    _tx_mutator_oob_stride(sock, hello, sni, stride, jit, preamble=b"")


def _tx_mutator_vec15(sock: socket.socket, hello: bytes, sni, stride: int, jit: int) -> None:
    _tx_mutator_oob_stride(sock, hello, sni, stride, jit, preamble=b"\x16\x03\x04\x00\x00")


def _tx_mutator_phantom(sock: socket.socket, hello: bytes, sni, _stride: int, _jit: int) -> None:
    if len(hello) <= 48 or hello[0] != 0x16:
        sock.sendall(hello)
        return
    hs = hello[5:]
    if sni is not None:
        hs_s = max(4, sni[2] - 5)
        hs_e = max(hs_s + 2, sni[3] - 5)
        half = max(1, (hs_e - hs_s) // 2)
        cuts = [hs_s, half, max(1, (hs_e - hs_s) - half)]
    else:
        cuts = [37, 24, 32]
    frames = _reframe_handshake_records(hs, cuts, 0x0303)
    _send_oob_segment(sock, frames[0], _rand_range(0x61, 0x7A))
    sock.sendall(b"".join(frames[1:]))


def _tx_mutator_fastpath(sock: socket.socket, hello: bytes, sni, _stride: int, _jit: int) -> None:
    if len(hello) <= 48 or hello[0] != 0x16:
        sock.sendall(hello)
        return
    hs = hello[5:]
    if sni is not None:
        hs_s = max(4, sni[2] - 5)
        hs_e = max(hs_s + 2, sni[3] - 5)
        mid = (hs_s + hs_e) // 2
        cuts = [hs_s, max(1, mid - hs_s), max(1, hs_e - mid)]
    else:
        cuts = [37, 19, 29]
    frames = _reframe_handshake_records(hs, cuts, 0x0303, alternating_versions=(0x0301, 0x0303))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    except OSError:
        pass
    _send_oob_segment(sock, frames[0], _rand_range(0x41, 0x5A))
    for frame in frames[1:]:
        sock.sendall(frame)


def _rfc_4rec_cuts(hello: bytes, hs: bytes, sni) -> list[int]:
    if sni is None:
        return [42, 28, 64]
    hs_start = max(1, sni[2] - 5)
    hs_end = max(hs_start + 2, sni[3] - 5)
    host_bytes = hs[hs_start:hs_end]
    dots = [i for i, b in enumerate(host_bytes) if b == 0x2E]
    cuts: list[int] = []
    if len(dots) >= 2:
        c1, c2 = hs_start + dots[0] + 1, hs_start + dots[-1]
        cuts.extend([c for c in (c1, c2 - c1) if c > 0])
    else:
        cuts.append(hs_start + max(1, len(host_bytes) // 2))
    consumed = sum(cuts)
    ks_off = _locate_keyshare_pivot(hello, sni[3]) - 5
    pivot = ks_off if (consumed + 8) < ks_off < (len(hs) - 8) else hs_end
    if pivot > consumed:
        cuts.append(pivot - consumed)
    return cuts


def _tx_mutator_rfc4rec(sock: socket.socket, hello: bytes, sni, _stride: int, _jit: int) -> None:
    if len(hello) <= 48 or hello[0] != 0x16:
        sock.sendall(hello)
        return
    frames = _reframe_handshake_records(hello[5:], _rfc_4rec_cuts(hello, hello[5:], sni), 0x0303)
    if len(frames) >= 2:
        sock.sendall(frames[0] + frames[1])
        if len(frames) > 2:
            sock.sendall(b"".join(frames[2:]))
    else:
        sock.sendall(b"".join(frames))


_TX_HANDLERS = {
    "uac_disoob_byte0_ttl1": _tx_uac_disoob_byte0,
    "uac_oob_insni5_ttl1": _tx_uac_oob_insni5,
    "mutator_vec01_oob_400": _tx_mutator_vec01,
    "mutator_vec15_oob_stride": _tx_mutator_vec15,
    "mutator_vec21_phantom_oob": _tx_mutator_phantom,
    "mutator_vec26_fastpath_oob": _tx_mutator_fastpath,
    "mutator_vec24_rfc_4rec": _tx_mutator_rfc4rec,
}


def transmit_client_hello(
    sock: socket.socket,
    hello: bytes,
    method: str,
    *,
    stride_bytes: int = 400,
    jitter_bytes: int = 20,
) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    handler = _TX_HANDLERS.get(method)
    if handler is None:
        sock.sendall(hello)
        return
    handler(sock, hello, _locate_sni_4tuple(hello), stride_bytes, jitter_bytes)


# =====================================================================
# Custom HTTPS over MemoryBIO + DPI bypass
# =====================================================================

def _decode_chunked(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while (nl := body.find(b"\r\n", pos)) >= 0:
        try:
            size = int(body[pos:nl].split(b";", 1)[0].strip(), 16)
        except ValueError:
            break
        if size <= 0:
            break
        start = nl + 2
        out.extend(body[start:start + size])
        pos = start + size + 2
    return bytes(out)


def _bio_handshake(sock: socket.socket, host: str, method: str, stride_bytes: int, deadline: float):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(inc, out, server_hostname=host)
    first_flight = True
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("TLS handshake timed out")
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            pass
        if pending := out.read():
            if first_flight:
                transmit_client_hello(sock, pending, method, stride_bytes=stride_bytes)
                first_flight = False
            else:
                sock.sendall(pending)
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionResetError("Peer closed during TLS handshake")
        inc.write(chunk)
    if tail := out.read():
        sock.sendall(tail)
    return tls, inc, out


def _bio_read_response(sock: socket.socket, tls, inc, deadline: float, max_bytes: int) -> bytes:
    raw = bytearray()
    while time.monotonic() <= deadline and len(raw) < max_bytes:
        try:
            data = tls.read(65536)
            if not data:
                break
            raw.extend(data)
        except ssl.SSLWantReadError:
            wire = sock.recv(65536)
            if not wire:
                break
            inc.write(wire)
        except ssl.SSLZeroReturnError:
            break
    return bytes(raw)


def _parse_http_response(raw_resp: bytes) -> tuple[int, dict[str, str], bytes]:
    header_blob, sep, resp_body = raw_resp.partition(b"\r\n\r\n")
    if not sep:
        raise OSError("Incomplete HTTP response")
    lines = header_blob.decode("iso-8859-1", errors="replace").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
    resp_headers = {
        k.strip().lower(): v.strip()
        for hdr in lines[1:]
        if ":" in hdr
        for k, v in (hdr.split(":", 1),)
    }
    if resp_headers.get("transfer-encoding", "").lower() == "chunked":
        resp_body = _decode_chunked(resp_body)
    if resp_headers.get("content-encoding", "").lower() == "gzip":
        try:
            resp_body = gzip.decompress(resp_body)
        except OSError:
            pass
    return status_code, resp_headers, resp_body


def _https_via_upstream(
    url: str, http_method: str, body: bytes | None, headers: dict[str, str] | None,
    upstream_proxy: str, timeout: float, max_bytes: int,
) -> tuple[int, dict[str, str], bytes]:
    import requests

    sess = requests.Session()
    sess.trust_env = False
    try:
        resp = sess.request(
            http_method, url, data=body,
            headers={"User-Agent": "Mozilla/5.0 UAC-Tor/1.0", **(headers or {})},
            proxies={"http": upstream_proxy, "https": upstream_proxy},
            timeout=timeout,
        )
        return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.content[:max_bytes]
    finally:
        sess.close()


def _build_http_wire(url: str, http_method: str, body: bytes | None, headers: dict[str, str] | None) -> tuple[str, int, bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    payload = body or b""
    req_headers = {
        "Host": host,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UAC-Tor/1.0",
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
        "Connection": "close",
        **(headers or {}),
    }
    if payload:
        req_headers.setdefault("Content-Length", str(len(payload)))
    wire = (
        f"{http_method} {path} HTTP/1.1\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in req_headers.items())
        + "\r\n"
    ).encode("ascii") + payload
    return host, port, wire


def _send_bio_https_once(
    target_ip: str, port: int, host: str, req_wire: bytes,
    method: str, stride_bytes: int, timeout: float, max_bytes: int,
) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection((target_ip, port), timeout=min(3.5, timeout)) as sock:
        sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        tls, inc, out = _bio_handshake(sock, host, method, stride_bytes, deadline)
        tls.write(req_wire)
        sock.sendall(out.read())
        return _parse_http_response(_bio_read_response(sock, tls, inc, deadline, max_bytes))


def custom_https_request(
    url: str,
    *,
    method: str = "uac_disoob_byte0_ttl1",
    stride_bytes: int = 400,
    http_method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 6.5,
    resolved_ips: list[str] | None = None,
    upstream_proxy: str = "",
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[int, dict[str, str], bytes]:
    if upstream_proxy:
        return _https_via_upstream(url, http_method, body, headers, upstream_proxy, timeout, max_bytes)
    host, port, req_wire = _build_http_wire(url, http_method, body, headers)
    targets = list(resolved_ips) if resolved_ips else resolve_unpoisoned_ipv4(host, timeout=min(3.0, timeout))
    if not targets:
        raise OSError(f"Unpoisoned DNS failed for {host}")
    last_exc: Exception | None = None
    for target_ip in targets[:2]:
        try:
            return _send_bio_https_once(target_ip, port, host, req_wire, method, stride_bytes, timeout, max_bytes)
        except Exception as exc:
            last_exc = exc
    raise OSError(f"{method} -> {host} failed: {last_exc}")


# =====================================================================
# Multi-source bridge acquisition & TCP reachability ranking
# =====================================================================

def load_local_pt_bridges(transport: str) -> list[str]:
    pt_path = find_tor_asset(PT_CONFIG_JSON)
    if pt_path is None or not pt_path.is_file():
        return []
    try:
        doc = json.loads(pt_path.read_text(encoding="utf-8"))
        items = (doc.get("bridges") or {}).get(transport.lower(), [])
        return [line for raw in items if (line := normalize_bridge_line(str(raw)))]
    except (OSError, ValueError, AttributeError):
        return []


def _parse_moat_json(payload: bytes, transport: str) -> list[str]:
    try:
        doc = json.loads(payload.decode("utf-8", errors="replace"))
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    raw_items: list[str] = list(doc.get(transport) or []) if isinstance(doc.get(transport), list) else []
    for entry in doc.get("settings") or []:
        br = entry.get("bridges") if isinstance(entry, dict) else None
        if isinstance(br, dict) and str(br.get("type", "")).lower() == transport:
            raw_items.extend(br.get("bridge_strings") or [])
    return list(dict.fromkeys(line for item in raw_items if (line := normalize_bridge_line(str(item)))))


def _sources_for_transport(transport: str, source: str) -> list[tuple[str, str, str, bytes | None, dict[str, str] | None]]:
    all_sources: list[tuple[str, str, str, bytes | None, dict[str, str] | None]] = [
        ("moat-builtin", MOAT_BUILTIN_URL, "GET", None, None),
        (
            "moat-settings",
            MOAT_SETTINGS_URL,
            "POST",
            json.dumps({"country": "ir", "transports": [transport]}).encode("utf-8"),
            {"Content-Type": "application/json"},
        ),
        *[(f"mirror-{i}", u, "GET", None, None) for i, u in enumerate(OFFICIAL_BRIDGE_LISTS.get(transport, ()), 1)],
    ]
    if transport in ("webtunnel", "obfs4"):
        all_sources.append(("bridgedb", BRIDGEDB_URL.format(transport=transport), "GET", None, None))
    if source == "moat":
        return [s for s in all_sources if s[0].startswith("moat") or s[0] == "bridgedb"]
    if source == "mirrors":
        return [s for s in all_sources if s[0].startswith("mirror")]
    return all_sources


def _pre_resolve_hosts(
    urls: list[str],
    *,
    disk_cache: dict[str, list[str]] | None,
    save_cache: Callable[[str, list[str]], None] | None,
    log: LogFn,
) -> dict[str, list[str]]:
    hosts = list(dict.fromkeys((urlsplit(u).hostname or "").lower() for u in urls if urlsplit(u).hostname))
    if not hosts:
        return {}
    resolved: dict[str, list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts), thread_name_prefix="tor-dns-pre") as pool:
        futs = {
            pool.submit(resolve_unpoisoned_ipv4, h, 3.5, disk_cache=disk_cache, save_cache=save_cache): h
            for h in hosts
        }
        for fut in concurrent.futures.as_completed(futs):
            ips = fut.result() if fut.exception() is None else []
            if ips:
                resolved[futs[fut]] = ips
    log(f"Tor DNS pre-resolve: {len(resolved)}/{len(hosts)} hosts resolved unpoisoned")
    return resolved


def _try_relay_url(
    url: str, transport: str, stride_bytes: int, upstream_proxy: str, timeout: float
) -> tuple[list[str], str] | None:
    for delivery in ("direct", "uac_disoob_byte0_ttl1", "mutator_vec01_oob_400"):
        try:
            code, _rh, raw = custom_https_request(
                url, method=delivery, stride_bytes=stride_bytes, upstream_proxy=upstream_proxy, timeout=timeout
            )
            if 200 <= code < 300:
                lines = _parse_moat_json(raw, transport) or extract_bridges_from_text(
                    raw.decode("utf-8", errors="replace"), transport
                )
                if lines:
                    return lines, delivery
        except Exception:
            continue
    return None


def _fetch_via_relay(
    transport: str, custom_relay: str, data_dir: Path | None, cancel: threading.Event, log: LogFn,
    *, stride_bytes: int = 400, upstream_proxy: str = "", timeout: float = 7.0,
) -> BridgeFetchResult | None:
    relays = [custom_relay.strip()] if custom_relay.lower().startswith("https://") else []
    relays.extend(u for u in relay_urls(data_dir) if u not in relays)
    for base in relays:
        targets = [base] if base.lower().endswith((".txt", ".json")) else [
            f"{base.rstrip('/')}/tor-bridges?transport={quote(transport)}",
            f"{base.rstrip('/')}/?url={quote(MOAT_BUILTIN_URL, safe='')}",
        ]
        for url in targets:
            if cancel.is_set():
                return None
            hit = _try_relay_url(url, transport, stride_bytes, upstream_proxy, timeout)
            if hit is not None:
                lines, delivery = hit
                log(f"Tor bridges: fetched {len(lines)} {transport} bridge(s) via relay ({delivery})")
                return BridgeFetchResult(tuple(lines), transport, f"relay:{delivery}", base, "OK")
    return None


def _fetch_bundled(transport: str) -> BridgeFetchResult:
    local_lines = load_local_pt_bridges(transport)
    if local_lines:
        return BridgeFetchResult(tuple(local_lines), transport, "bundled", "bundled", "local pt_config.json")
    if transport == "snowflake":
        return BridgeFetchResult(DEFAULT_SNOWFLAKE_BRIDGES, "snowflake", "builtin", "bundled", "snowflake default")
    return BridgeFetchResult(transport=transport, detail="No bundled bridges for this transport")


def _try_one_source(
    src, transport: str, method: str, resolved_map: dict[str, list[str]],
    stride_bytes: int, upstream_proxy: str, timeout: float,
) -> list[str]:
    src_name, url, verb, body, hdrs = src
    host = (urlsplit(url).hostname or "").lower()
    ips = resolved_map.get(host, [])
    if not upstream_proxy and not ips:
        return []
    try:
        code, _rh, raw = custom_https_request(
            url, method=method, stride_bytes=stride_bytes, http_method=verb, body=body,
            headers=hdrs, resolved_ips=ips, upstream_proxy=upstream_proxy, timeout=timeout,
        )
        if not 200 <= code < 300:
            return []
        return (
            _parse_moat_json(raw, transport)
            if src_name.startswith("moat")
            else extract_bridges_from_text(raw.decode("utf-8", errors="replace"), transport)
        )
    except Exception:
        return []


def _collect_with_method(
    chosen_sources: list, transport: str, source: str, method: str,
    resolved_map: dict[str, list[str]], stride_bytes: int, upstream_proxy: str,
    timeout: float, cancel: threading.Event, log: LogFn,
) -> tuple[list[str], str]:
    collected: list[str] = []
    win_source = ""
    for src in chosen_sources:
        if cancel.is_set():
            return [], ""
        lines = _try_one_source(src, transport, method, resolved_map, stride_bytes, upstream_proxy, timeout)
        if not lines:
            continue
        win_source = win_source or src[0]
        collected.extend(ln for ln in lines if ln not in collected)
        log(f"Tor bridges: +{len(lines)} {transport} bridge(s) from {src[0]}")
        if len(collected) >= 4 or source != "auto":
            break
    return collected, win_source


def _ordered_fetch_methods(upstream_proxy: str, last_winner: str) -> list[str]:
    if upstream_proxy:
        return ["proxy"]
    methods = list(_SILENT_METHODS)
    if last_winner in methods:
        methods.remove(last_winner)
        methods.insert(0, last_winner)
    return methods


def _normalize_fetch_transport(transport: str) -> str:
    clean = str(transport or "").strip().lower()
    return clean if clean in ("webtunnel", "obfs4", "snowflake") else "webtunnel"


def _fetch_relay_strict(
    transport: str, custom_relay: str, data_dir: Path | None, cancel: threading.Event,
    log: LogFn, stride_bytes: int, upstream_proxy: str, timeout: float,
) -> BridgeFetchResult:
    res = _fetch_via_relay(
        transport, custom_relay, data_dir, cancel, log,
        stride_bytes=stride_bytes, upstream_proxy=upstream_proxy, timeout=timeout,
    )
    if res is not None and res.ok:
        return res
    return BridgeFetchResult(transport=transport, detail="Relay unavailable")


def _fetch_across_methods(
    chosen_sources: list, transport: str, source: str, methods: list[str],
    resolved_map: dict[str, list[str]], stride_bytes: int, upstream_proxy: str,
    timeout: float, cancel: threading.Event, log: LogFn,
) -> BridgeFetchResult | None:
    for method in methods:
        if cancel.is_set():
            return BridgeFetchResult(transport=transport, detail="cancelled")
        collected, win_source = _collect_with_method(
            chosen_sources, transport, source, method, resolved_map,
            stride_bytes, upstream_proxy, timeout, cancel, log,
        )
        if collected:
            return BridgeFetchResult(tuple(collected), transport, method, win_source, "OK")
    return None


def _auto_relay_or_bundled(
    transport: str, source: str, custom_relay: str, data_dir: Path | None,
    cancel: threading.Event, log: LogFn, stride_bytes: int, upstream_proxy: str, timeout: float,
) -> BridgeFetchResult:
    if source == "auto" and not cancel.is_set():
        rel = _fetch_relay_strict(
            transport, custom_relay, data_dir, cancel, log, stride_bytes, upstream_proxy, timeout
        )
        if rel.ok:
            return rel
    return _fetch_bundled(transport)


def auto_fetch_bridges(
    transport: str,
    *,
    source: str = "auto",
    stride_bytes: int = 400,
    custom_relay: str = "",
    upstream_proxy: str = "",
    data_dir: Path | None = None,
    last_winner: str = "",
    dns_cache: dict[str, list[str]] | None = None,
    save_dns_cache: Callable[[str, list[str]], None] | None = None,
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
    timeout: float = 6.0,
) -> BridgeFetchResult:
    transport = _normalize_fetch_transport(transport)
    source = str(source or "auto").strip().lower()
    cancel_ev = cancel or threading.Event()
    log_fn = log or (lambda _m: None)
    log_fn(f"Tor bridge fetch: transport={transport} source={source}")

    if source == "bundled":
        return _fetch_bundled(transport)
    if source == "relay":
        return _fetch_relay_strict(
            transport, custom_relay, data_dir, cancel_ev, log_fn, stride_bytes, upstream_proxy, timeout
        )

    chosen_sources = _sources_for_transport(transport, source)
    resolved_map = {} if upstream_proxy else _pre_resolve_hosts(
        [s[1] for s in chosen_sources], disk_cache=dns_cache, save_cache=save_dns_cache, log=log_fn
    )
    methods = _ordered_fetch_methods(upstream_proxy, last_winner)
    hit = _fetch_across_methods(
        chosen_sources, transport, source, methods, resolved_map,
        stride_bytes, upstream_proxy, timeout, cancel_ev, log_fn,
    )
    if hit is not None:
        return hit
    return _auto_relay_or_bundled(
        transport, source, custom_relay, data_dir, cancel_ev, log_fn, stride_bytes, upstream_proxy, timeout
    )


def _probe_single_bridge(line: str, timeout: float, cancel: threading.Event) -> tuple[str, int]:
    if cancel.is_set():
        return line, 0
    tr = bridge_transport(line)
    if tr == "snowflake":
        return line, 1
    ep = bridge_endpoint(line)
    if ep is None:
        return line, 0
    host, port = ep
    if tr == "webtunnel":
        match = re.search(r"\burl=https?://([^/\s:]+)(?::(\d+))?", line)
        if match:
            host = match.group(1)
            port = int(match.group(2) or 443)
            ips = resolve_unpoisoned_ipv4(host, timeout=min(2.2, timeout))
            host = ips[0] if ips else host
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return line, max(1, int((time.perf_counter() - started) * 1000))
    except OSError:
        return line, 0


def rank_reachable_bridges(
    bridges: list[str],
    *,
    timeout: float = 2.5,
    max_workers: int = 12,
    cancel: threading.Event | None = None,
) -> list[tuple[str, int]]:
    if not bridges:
        return []
    cancel = cancel or threading.Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(bridges))) as pool:
        results = [item for item in pool.map(lambda ln: _probe_single_bridge(ln, timeout, cancel), bridges) if item[1] > 0]
    results.sort(key=lambda item: item[1])
    return results
