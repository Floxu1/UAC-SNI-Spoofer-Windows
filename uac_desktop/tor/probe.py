"""Verification probes and real GeoIP country detection for UAC Tor."""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from ipaddress import ip_address

import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import requests
from urllib3 import HTTPSConnectionPool, Timeout
from urllib3.exceptions import HTTPError

_INVALID_CODES = frozenset({"", "XX", "T1", "??", "A1", "A2"})
_HEADERS = {"User-Agent": "Mozilla/5.0 UAC-Tor/1.0", "Connection": "close"}
TOR_CHECK_HOST = "check.torproject.org"
_TOR_CHECK_PATH = "/api/ip"
_GEOIP_URLS = (
    "https://ipwho.is/{ip}",
    "https://ipapi.co/{ip}/json/",
)


@dataclass(frozen=True)
class TorExitInfo:
    ok: bool = False
    is_tor: bool = False
    ip: str = ""
    country: str = ""
    city: str = ""
    isp: str = ""
    latency_ms: int = 0
    detail: str = ""


def _valid_cc(value: str) -> str:
    cc = str(value or "").strip().upper()
    return cc if (len(cc) == 2 and cc.isalpha() and cc.isascii() and cc not in _INVALID_CODES) else ""


def _probe_torproject(session: requests.Session, proxies: dict[str, str], timeout: float) -> tuple[str, bool, int, str]:
    try:
        started = time.perf_counter()
        resp = session.get(
            f"https://{TOR_CHECK_HOST}{_TOR_CHECK_PATH}", proxies=proxies, timeout=timeout, headers=_HEADERS
        )
        if resp.ok:
            data = resp.json()
            ip = str(data.get("IP", "") or "").strip()
            ms = max(1, int((time.perf_counter() - started) * 1000))
            return ip, bool(data.get("IsTor", False)), ms, ""
        return "", False, 0, f"torproject: HTTP {resp.status_code}"
    except Exception as exc:
        return "", False, 0, f"torproject: {type(exc).__name__}"


def _probe_cf_trace(session: requests.Session, proxies: dict[str, str], timeout: float) -> tuple[str, str, int, str]:
    try:
        started = time.perf_counter()
        resp = session.get(
            "https://www.cloudflare.com/cdn-cgi/trace", proxies=proxies, timeout=timeout, headers=_HEADERS
        )
        if resp.ok:
            fields = {k: v for line in resp.text.splitlines() if "=" in line for k, v in (line.split("=", 1),)}
            ip = str(fields.get("ip", "") or "").strip()
            cc = _valid_cc(fields.get("loc", ""))
            ms = max(1, int((time.perf_counter() - started) * 1000))
            return ip, cc, ms, ""
        return "", "", 0, f"trace: HTTP {resp.status_code}"
    except Exception as exc:
        return "", "", 0, f"trace: {type(exc).__name__}"


def _lookup_online_geoip(session: requests.Session, proxies: dict[str, str], ip: str) -> tuple[str, str, str]:
    country = city = isp = ""
    for template in _GEOIP_URLS:
        try:
            resp = session.get(template.format(ip=ip), proxies=proxies, timeout=6.0, headers=_HEADERS)
            if not resp.ok:
                continue
            doc = resp.json()
            country = country or _valid_cc(doc.get("country_code") or doc.get("countryCode") or doc.get("country"))
            city = city or str(doc.get("city") or "").strip()
            conn = doc.get("connection") if isinstance(doc.get("connection"), dict) else {}
            isp = isp or str(conn.get("isp") or doc.get("org") or doc.get("isp") or "").strip()
            if country:
                break
        except Exception:
            continue
    return country, city, isp


def verify_tor_exit(socks_port: int, *, control=None, timeout: float = 14.0) -> TorExitInfo:
    """Verify live Tor exit IP and resolve its real 2-letter ISO country (never 'T1')."""
    proxies = {
        "http": f"socks5h://127.0.0.1:{int(socks_port)}",
        "https": f"socks5h://127.0.0.1:{int(socks_port)}",
    }
    session = requests.Session()
    session.trust_env = False
    errors: list[str] = []
    try:
        ip, is_tor, latency_ms, err = _probe_torproject(session, proxies, timeout)
        if err:
            errors.append(err)
        country = ""
        if not ip:
            ip, country, latency_ms, err2 = _probe_cf_trace(session, proxies, min(8.0, timeout))
            if err2:
                errors.append(err2)
        if not ip:
            return TorExitInfo(ok=False, detail="; ".join(errors) or "Tor exit probe failed")

        if not country and control is not None:
            country = _valid_cc(control.ip_to_country(ip))
        city = isp = ""
        if not country:
            country, city, isp = _lookup_online_geoip(session, proxies, ip)
        return TorExitInfo(
            ok=True,
            is_tor=is_tor,
            ip=ip,
            country=country,
            city=city,
            isp=isp,
            latency_ms=latency_ms,
            detail="Tor verified" if is_tor else "SOCKS exit verified",
        )
    finally:
        session.close()


def verify_tun(source_ip: str, dns_server: str, cancel: threading.Event) -> tuple[bool, str]:
    """Prove that DNS and HTTPS work using the TUN address as the socket source."""
    if cancel.is_set():
        return False, "cancelled"
    query = dns.message.make_query(TOR_CHECK_HOST, dns.rdatatype.A)
    try:
        answer = dns.query.udp(query, dns_server, source=source_ip, timeout=4.0)
    except (OSError, dns.exception.DNSException) as exc:
        return False, f"TUN DNS: {type(exc).__name__}"
    if answer.rcode() != dns.rcode.NOERROR:
        return False, f"TUN DNS: {dns.rcode.to_text(answer.rcode())}"
    addresses = [
        item.address
        for rrset in answer.answer if rrset.rdtype == dns.rdatatype.A
        for item in rrset if ip_address(item.address).is_global
    ]
    if not addresses:
        return False, "TUN DNS did not return a public IPv4 address"

    detail = "TUN HTTPS probe failed"
    for address in addresses[:2]:
        if cancel.is_set():
            return False, "cancelled"
        try:
            with HTTPSConnectionPool(
                address, server_hostname=TOR_CHECK_HOST, assert_hostname=TOR_CHECK_HOST,
                source_address=(source_ip, 0), cert_reqs="CERT_REQUIRED",
                ca_certs=requests.certs.where(), timeout=Timeout(total=8.0), retries=False,
            ) as pool:
                response = pool.request(
                    "GET", _TOR_CHECK_PATH, redirect=False, headers={**_HEADERS, "Host": TOR_CHECK_HOST},
                )
                if cancel.is_set():
                    return False, "cancelled"
                if response.status != 200:
                    detail = f"TUN HTTPS: HTTP {response.status}"
                    continue
                data = json.loads(response.data)
                if not isinstance(data, dict) or data.get("IsTor") is not True:
                    return False, "TUN HTTPS reached the internet outside Tor"
                if ip_address(data.get("IP", "")).is_global:
                    return True, "TUN DNS, HTTPS and Tor exit verified"
                detail = "TUN HTTPS did not return a valid Tor exit IP"
        except (OSError, ValueError, HTTPError) as exc:
            detail = f"TUN HTTPS: {type(exc).__name__}"
    return False, detail


def verify_http_proxy(http_port: int, timeout: float = 10.0) -> tuple[bool, str]:
    """Confirm browsers can actually load HTTPS websites through the local proxy port."""
    proxies = {
        "http": f"http://127.0.0.1:{int(http_port)}",
        "https": f"http://127.0.0.1:{int(http_port)}",
    }
    session = requests.Session()
    session.trust_env = False
    last_err = "proxy probe failed"
    try:
        for url in ("https://check.torproject.org/api/ip", "https://www.gstatic.com/generate_204"):
            try:
                resp = session.get(url, proxies=proxies, timeout=timeout, headers=_HEADERS)
                if resp.status_code == 204 or (resp.status_code == 200 and resp.json().get("IP")):
                    return True, f"HTTPS {resp.status_code}"
                last_err = f"HTTP {resp.status_code}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
        return False, last_err
    finally:
        session.close()


def quick_tor_ping(socks_port: int, timeout: float = 8.0) -> int:
    proxies = {"https": f"socks5h://127.0.0.1:{int(socks_port)}"}
    session = requests.Session()
    session.trust_env = False
    started = time.perf_counter()
    try:
        resp = session.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=timeout)
        return max(1, int((time.perf_counter() - started) * 1000)) if resp.status_code in (200, 204) else 0
    except Exception:
        return 0
    finally:
        session.close()
