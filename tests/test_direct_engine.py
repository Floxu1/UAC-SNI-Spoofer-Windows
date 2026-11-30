from dataclasses import replace
from contextlib import ExitStack
import socket
import socketserver
import struct
import threading
from types import SimpleNamespace

import dns.message
import dns.rrset
import pytest

from uac_desktop.direct import carrier, coordinator, output, probe
from uac_desktop.direct.coordinator import DirectCoordinator, DirectOptions
from uac_desktop.direct.output import TUN_INTERFACE, build_tun_config
from uac_desktop.direct.resolvers import MOZILLA_DOH, RESOLVERS, parse_resolver, resolver_catalog
from uac_desktop.direct.store import DirectSettings, DirectStore, read_json, write_json
from uac_desktop.direct.xray import build_config


@pytest.mark.parametrize("winner,expected", [(12, True), (34, False)])
def test_direct_tun_readiness_uses_windows_route_table(monkeypatch, winner, expected):
    def interface_index(_destination, result):
        result._obj.value = winner
        return 0

    def tun_index(_luid, result):
        result._obj.value = 12
        return 0

    def interface_alias(_luid, buffer, _count):
        buffer.value = "UAC-Spoofer Direct" if winner == 12 else "Another VPN"
        return 0

    iphlp = SimpleNamespace(ConvertInterfaceAliasToLuid=lambda *_: 0, ConvertInterfaceLuidToIndex=tun_index,
                            GetBestInterface=interface_index, ConvertInterfaceIndexToLuid=lambda *_: 0,
                            ConvertInterfaceLuidToAlias=interface_alias)
    monkeypatch.setattr(output.sys, "platform", "win32")
    monkeypatch.setattr(output.ctypes, "windll", SimpleNamespace(iphlpapi=iphlp), raising=False)

    result = output._tun_routes(diagnose=not expected)
    assert result.ok is expected
    if not expected:
        assert "1.1.1.1: ifIndex=34 alias=Another VPN" in result.detail


def test_tun_dns_stops_before_transmitting_when_socket_uses_physical_interface(monkeypatch):
    sent = []
    closed = []
    sock = SimpleNamespace(getsockname=lambda: ("192.168.1.2", 55000),
                           sendall=sent.append, close=lambda: closed.append(True))
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *_: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("1.1.1.1", 53))
    ])
    monkeypatch.setattr(probe.socket, "create_connection", lambda *_args, **_kwargs: sock)

    result = probe.verify_dns(0, "1.1.1.1", expected_source=output.TUN_IPV4)
    assert not result.ok and "192.168.1.2" in result.detail
    assert closed and not sent


@pytest.mark.parametrize("route_index,exit_match,accepted", [
    (94, True, True),
    (6, True, False),
    (94, False, False),
])
def test_chained_tun_checks_https_destination_and_exit(monkeypatch, route_index, exit_match, accepted):
    monkeypatch.setattr(output, "_tun_routes", lambda: probe.ProbeResult(True, "TUN ready"))
    monkeypatch.setattr(output, "_tun_interface_index", lambda: (94, 0))
    monkeypatch.setattr(output, "_best_interface", lambda address: (route_index, 0))
    monkeypatch.setattr(output, "_route_detail", lambda address, index, code: f"{address} via {index}")
    monkeypatch.setattr(output, "verify_dns", lambda *args, **kwargs: probe.ProbeResult(True, "DNS OK"))
    monkeypatch.setattr(output.socket, "getaddrinfo", lambda *_: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("104.16.123.96", 443))
    ])
    called = []

    def trace(port, *, check_destination=None):
        called.append(port)
        if check_destination:
            check_destination("104.16.123.96")
        return {"ip": "192.0.2.1" if port == 0 or exit_match else "192.0.2.2"}

    monkeypatch.setattr(output, "trace", trace)
    result = output.verify_tun(10856, "1.1.1.1", chained=True, cancel=threading.Event())
    assert result.ok is accepted
    assert result.route_mismatch is (route_index != 94)
    assert called == ([] if route_index != 94 else [0, 10856])
    assert result.route_hosts == (("104.16.123.96",) if route_index != 94 else ())


@pytest.mark.parametrize("repaired", [True, False])
def test_direct_repairs_only_tun_once_when_https_route_conflicts(tmp_path, monkeypatch, repaired):
    events = []
    results = []
    direct = DirectCoordinator(tmp_path / "data", tmp_path, status=results.append, log=lambda _: None)
    settings = replace(DirectSettings(), auto_select_dns=False, pinned_dns="")
    conflict = probe.ProbeResult(False, "HTTPS route via Ethernet", True, ("104.16.123.96",))

    def carrier_start(*args):
        events.append("carrier-start")
        return SimpleNamespace(port=19000, selected_peer="192.0.2.1:443",
                               close=lambda: events.append("carrier-close"))

    def start_tun(*args, route_hosts=(), **kwargs):
        events.append(("tun-start", route_hosts))
        args[10](True)
        return SimpleNamespace(close=lambda: events.append("tun-close"))

    monkeypatch.setattr(direct._carrier, "start", carrier_start)
    monkeypatch.setattr(coordinator, "build_config", lambda *args, **kwargs: {})
    monkeypatch.setattr(coordinator, "start_xray", lambda *args, **kwargs: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(coordinator, "start_tun", start_tun)
    monkeypatch.setattr(coordinator, "loopback_ports", lambda *args, **kwargs: (19001, 19002, 19003))
    monkeypatch.setattr(coordinator, "_physical_uplink_mtu", lambda: 1500)
    for name in ("verify_payload", "verify_http_proxy"):
        monkeypatch.setattr(coordinator, name, lambda *args: probe.ProbeResult(True, "OK"))
    outcomes = iter((conflict, probe.ProbeResult(True, "TUN verified") if repaired else conflict))
    monkeypatch.setattr(coordinator, "verify_tun", lambda *args: next(outcomes))
    monkeypatch.setattr(coordinator, "xray_traffic", lambda *_: None)
    monkeypatch.setattr(direct, "_read_exit", lambda *_: None)
    options = DirectOptions(vpn=True, kill_switch=True)
    with ExitStack() as cleanup:
        args = (cleanup, settings, options, tmp_path, 10856, 10857, False, lambda allowed: events.append(allowed))
        if repaired:
            assert direct._connect_route(*args).tun is not None
        else:
            with pytest.raises(output.OutputError, match="HTTPS route via Ethernet"):
                direct._connect_route(*args)
    assert events == ["carrier-start", ("tun-start", ()), True, False, "tun-close",
                      ("tun-start", ("104.16.123.96",)), True, False, "tun-close", "carrier-close"]


@pytest.mark.parametrize("detail,excluded", [
    ("wireguard tunnel stale: no valid data from peer", "162.159.198.38"),
    ("Direct helper exited (code 1)", None),
])
def test_direct_recovery_avoids_only_a_stale_peer(tmp_path, monkeypatch, detail, excluded):
    calls = []
    log = []
    direct = DirectCoordinator(tmp_path / "data", tmp_path, status=lambda _: None, log=log.append)
    attempt = object.__new__(carrier.NativeAttempt)
    attempt.selected_peer = "162.159.198.38:443"
    attempt._failure = detail
    attempt._process = SimpleNamespace(poll=lambda: 1)
    attempt._reader = SimpleNamespace(join=lambda **kwargs: None)

    def connect_route(*args, excluded_ip):
        calls.append(excluded_ip)
        return SimpleNamespace(tun=None, carrier=attempt if len(calls) == 1 else None,
                               healthy=lambda: True, probe_port=40000, dns_lab_port=40001)

    def monitor(*args):
        if len(calls) == 1:
            return "A Direct connection helper stopped"
        direct._stop.set()
        carrier.ensure_active(direct._stop)

    monkeypatch.setattr(direct, "_connect_route", connect_route)
    monkeypatch.setattr(direct, "_monitor", monitor)
    monkeypatch.setattr(direct._carrier, "remember_verified", lambda *_: None)
    monkeypatch.setattr(coordinator, "_network_key", lambda: "wifi")
    monkeypatch.setattr(coordinator, "NetworkNotifications", lambda *_: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(coordinator, "WindowsProxy", lambda *_: SimpleNamespace(
        bind_session=lambda *args, **kwargs: None, restore_session=lambda: None,
    ))
    direct._run(DirectOptions(vpn=False, system_proxy=False), DirectSettings())
    assert calls == [None, excluded]
    assert any(f"Direct carrier stopped: {detail}" in line for line in log)


def test_settings_round_trip_excludes_unrecognized_values(tmp_path):
    store = DirectStore(tmp_path / "direct")
    write_json(store.settings_path, {"scan_ranges_by_latency": True, "private_key": "private", "hello_lengths": "0;3 5"})
    assert store.settings().scan_mode == "thorough"
    assert store.settings().hello_lengths == "1,3,5"
    settings = store.save_settings(replace(store.settings(), exit_country_code=" us ", connection_mode="proxy"))
    target = tmp_path / "backup.json"
    store.export_settings(target)
    assert "private_key" not in read_json(target)["settings"]
    restored = DirectStore(tmp_path / "restored").import_settings(target)
    assert restored == settings and restored.exit_country_code == "us"
    target.write_text("{}")
    with pytest.raises(ValueError, match="settings backup"):
        store.import_settings(target)


def test_saved_profiles_follow_source_network_expiry_and_exclusion(tmp_path, monkeypatch):
    now = 100_000
    monkeypatch.setattr("uac_desktop.direct.store.time.time", lambda: now)
    store = DirectStore(tmp_path)
    h2 = {"masque_transport": "h2", "h2_fragmentation": False, "token": "never persisted"}
    store.save_verified("pow", "wifi", "192.0.2.7:1701", h2)
    store.save_verified("direct", "wifi", "192.0.2.8:443", h2)
    assert store.find_profile("wifi").source == "direct"
    profile = store.find_profile("wifi", "192.0.2.8")
    assert profile.source == "pow" and profile.peer == "192.0.2.7:443"
    assert profile.options == {"h2_fragmentation": False}
    assert not store.find_profile("ethernet")
    now += 86401
    assert not store.find_profile("wifi")


def test_carrier_fallback_order_only_after_carrier_failure(tmp_path, monkeypatch):
    store = DirectStore(tmp_path)
    store.save_verified("direct", "wifi", "192.0.2.7", {"masque_transport": "h2"})
    attempts = []
    current = carrier.DirectCarrier(store, tmp_path / "pow.toml", lambda: "wifi", lambda _: None)
    monkeypatch.setattr(carrier, "check_binary", lambda _: "source")

    def attempt(_settings, _cancel, *, excluded_ip=None, compatibility=False, remembered=None):
        profile = "remembered" if remembered else "compatibility" if compatibility else "primary"
        attempts.append((profile, excluded_ip))
        if profile != "compatibility" and excluded_ip is None:
            raise carrier.CarrierError("masque: CONNECT failed")
        return profile

    monkeypatch.setattr(current, "_attempt", attempt)
    assert current.start(DirectSettings(), threading.Event()) == "compatibility"
    assert [name for name, _ in attempts] == ["primary", "remembered", "compatibility"]
    attempts.clear()
    assert current.start(DirectSettings(), threading.Event(), "192.0.2.7") == "primary"
    assert attempts == [("primary", "192.0.2.7")]
    assert not carrier.permits_retry("account: certificate provisioning failed")
    assert carrier.permits_retry("Direct carrier startup budget expired")


def _dns_response(query, address):
    request = dns.message.from_wire(query)
    response = dns.message.make_response(request)
    response.answer.append(dns.rrset.from_text(request.question[0].name, 30, "IN", "A", address))
    return response.to_wire()


def test_doh_verifies_question_transaction_and_public_a_record():
    query = probe._query("www.google.com", 0)
    assert probe.answers_with_public_ipv4(query, _dns_response(query, "8.8.8.8"))
    assert not probe.answers_with_public_ipv4(query, _dns_response(query, "192.168.1.1"))
    unrelated = probe._query("www.example.com", 0)
    assert not probe.answers_with_public_ipv4(query, _dns_response(unrelated, "8.8.8.8"))
    assert not probe.answers_with_public_ipv4(query, _dns_response(query, "8.8.8.8")[:-1])


def test_dns_lab_catalog_round_trip_and_real_tcp_measurements(tmp_path):
    class DnsServer(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            size = struct.unpack("!H", probe.recv_exact(self.request, 2))[0]
            response = _dns_response(probe.recv_exact(self.request, size), "8.8.8.8")
            self.request.sendall(struct.pack("!H", len(response)) + response)

    with socketserver.TCPServer(("127.0.0.1", 0), DnsServer) as server:
        handler = threading.Thread(target=server.serve_forever, daemon=True)
        handler.start()
        try:
            chosen = parse_resolver(f"tcp://127.0.0.1:{server.server_address[1]}")
            scan = probe.scan_dns((chosen,), 0, threading.Event())
            assert scan[0].attempts == len(scan[0].samples) == 4
            assert scan[0].latency >= 1
        finally:
            server.shutdown()
            handler.join(2)
    assert parse_resolver("2001:4860:4860::8888").url == "tcp://[2001:4860:4860::8888]"
    with pytest.raises(ValueError):
        parse_resolver("https://user:secret@example.com/")
    store = DirectStore(tmp_path)
    store.save_settings(replace(store.settings(), auto_select_dns=False, custom_dns=(chosen.url, chosen.url),
                                pinned_dns=chosen.url))
    saved = store.settings()
    assert saved.pinned_dns == chosen.url and saved.custom_dns == (chosen.url,)
    assert resolver_catalog(saved.custom_dns)[-1] == chosen


def test_aetherst_dns_catalog_and_pinned_resolver(tmp_path):
    chosen = parse_resolver("udp://[2001:4860:4860::8888]:53")
    assert chosen.label == "Google" and chosen.protocol == "UDP"
    catalog = resolver_catalog((chosen.url,))
    assert len({item.url for item in catalog if item.protocol == "UDP"}) == 30
    assert parse_resolver("udp://10.202.10.10").label == "Radar"
    assert all(item.protocol == "DoH" for item in RESOLVERS)

    store = DirectStore(tmp_path)
    store.save_settings(replace(store.settings(), pinned_dns=chosen.url, custom_dns=(chosen.url,)))
    assert store.settings().pinned_dns == chosen.url
    assert store.settings().custom_dns == ()
    config = build_config(DirectSettings(iran_direct=False), 46501, exit_port=46503, session_dns=chosen)
    server = config["dns"]["servers"][0]
    assert (server["tag"], server["address"], server["port"]) == ("dns-unfiltered", chosen.host, 53)


@pytest.mark.parametrize("host", ("127.0.0.1", "::1"))
def test_dns_lab_measures_real_udp_answers(host):
    class DnsServer(socketserver.BaseRequestHandler):
        def handle(self):
            query, sock = self.request
            sock.sendto(_dns_response(query, "8.8.8.8"), self.client_address)

    class LocalServer(socketserver.UDPServer):
        address_family = socket.AF_INET6 if host == "::1" else socket.AF_INET

    try:
        server = LocalServer((host, 0), DnsServer)
    except OSError:
        if host == "::1":
            pytest.skip("IPv6 loopback unavailable")
        raise
    with server:
        handler = threading.Thread(target=server.serve_forever, daemon=True)
        handler.start()
        try:
            address = "[::1]" if host == "::1" else host
            chosen = parse_resolver(f"udp://{address}:{server.server_address[1]}")
            scan, = probe.scan_dns((chosen,), 0, threading.Event())
            assert scan.attempts == len(scan.samples) == 4
        finally:
            server.shutdown()
            handler.join(2)


def test_dns_lab_route_bypasses_interception_and_pinned_dns_reaches_tun():
    settings = DirectSettings(iran_direct=False)
    chosen = parse_resolver("https://dns.google/dns-query")
    config = build_config(settings, 46501, exit_port=46503, dns_lab_port=46504, session_dns=chosen)
    assert config["dns"]["servers"][0]["address"] == chosen.url
    assert config["dns"]["hosts"][chosen.host] == list(chosen.bootstrap)
    rules = config["routing"]["rules"]
    assert "dns-lab-in" not in rules[0]["inboundTag"]
    assert rules[1]["inboundTag"] == ["dns-lab-in"]
    assert rules[1]["outboundTag"] == rules[2]["outboundTag"] == "direct-wireguard-dns"
    assert next(o for o in config["outbounds"] if o["tag"] == "direct-wireguard")["targetStrategy"] == "UseIPv4"
    tun = build_tun_config(settings, 46501, "1.1.1.1", 1280, "all", [], "mixed")
    assert tun["dns"]["servers"][0]["detour"] == "proxy"
    assert next(o for o in tun["outbounds"] if o["tag"] == "proxy")["server_port"] == 46501


@pytest.mark.parametrize("iran_direct", (True, False))
def test_pinned_dns_is_not_repeated_as_a_fallback(iran_direct):
    config = build_config(DirectSettings(iran_direct=iran_direct), 46501, exit_port=46503,
                          session_dns=parse_resolver(MOZILLA_DOH))
    servers = config["dns"]["servers"]
    pinned, = [server for server in servers if server["address"] == MOZILLA_DOH]
    assert pinned["tag"] == "dns-unfiltered" and not pinned.get("skipFallback")
    assert ("domain:youtube.com" in pinned.get("domains", [])) is iran_direct
    assert any(server["address"] == "https://dns.google/dns-query" for server in servers)


def test_dns_apply_rebuilds_the_existing_direct_session(tmp_path, monkeypatch):
    ready = threading.Event()
    rebuilt = threading.Event()
    calls = []

    def report(status):
        if status.phase == "connected":
            (rebuilt if len(calls) > 1 else ready).set()

    def connect_route(_stack, settings, _options, _directory, socks, http, _paused, _allow, *, excluded_ip=None):
        assert excluded_ip is None
        calls.append(settings)
        return SimpleNamespace(tun=None, carrier=None, healthy=lambda: True,
                               socks_port=socks, http_port=http, probe_port=40000,
                               dns_lab_port=40001, stats_port=40002)

    current = DirectCoordinator(tmp_path / "direct", tmp_path, status=report, log=lambda _: None)
    monkeypatch.setattr(coordinator, "_network_key", lambda: "wifi")
    monkeypatch.setattr(coordinator, "xray_traffic", lambda *_args: None)
    monkeypatch.setattr(coordinator, "NetworkNotifications", lambda _event: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(coordinator, "WindowsProxy", lambda _log: SimpleNamespace(
        bind_session=lambda *args, **kwargs: None, restore_session=lambda: None,
    ))
    monkeypatch.setattr(current, "_connect_route", connect_route)
    assert current.connect(DirectOptions(vpn=False, system_proxy=False))
    try:
        assert ready.wait(2)
        worker = current._worker
        dns_settings = replace(current.store.settings(), auto_select_dns=False, pinned_dns="tcp://9.9.9.9")
        assert current.reload_dns(dns_settings)
        assert rebuilt.wait(2)
        assert current._worker is worker
        assert calls[-1].pinned_dns == dns_settings.pinned_dns and not calls[-1].auto_select_dns
    finally:
        current.disconnect()
        assert current.wait(3)


def test_dns_verification_uses_real_socks_connect_and_tcp_framing():
    class Fixture(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(2)
            assert probe.recv_exact(sock, 3) == b"\x05\x01\x00"
            sock.sendall(b"\x05\x00")
            assert probe.recv_exact(sock, 10) == b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x35"
            sock.sendall(b"\x05\x00\x00\x03\x09localhost\x00\x00")
            size = struct.unpack("!H", probe.recv_exact(sock, 2))[0]
            response = _dns_response(probe.recv_exact(sock, size), "8.8.8.8")
            sock.sendall(struct.pack("!H", len(response)) + response)

    with socketserver.TCPServer(("127.0.0.1", 0), Fixture) as server:
        handler = threading.Thread(target=server.handle_request, daemon=True)
        handler.start()
        assert probe.verify_dns(server.server_address[1], "1.1.1.1").ok
        handler.join(2)
        assert not handler.is_alive()


def test_xray_and_tun_config_keep_requested_output_policy():
    settings = DirectSettings(udp_noise=True)
    config = build_config(settings, 46501, http_port=46502, exit_port=46503, country_exit=True)
    rules = config["routing"]["rules"]
    assert rules[0]["outboundTag"] == "dns-out"
    assert any(rule.get("domain", [""])[0] == "domain:youtube.com" and rule["outboundTag"] == "direct-wireguard" for rule in rules)
    assert any(rule.get("network") == "udp" and rule["outboundTag"] == "block" for rule in rules)
    assert "burstObservatory" not in config
    plain = build_config(settings, 46501, mask_ports={"oob": 46504, "record-sni": 46505})
    tags = {outbound["tag"] for outbound in plain["outbounds"]}
    assert {"direct-hello-oob", "direct-hello-record-sni", "direct-hello-record-small", "direct-udp-noise"} <= tags
    tun = build_tun_config(settings, 46501, "1.1.1.1", 1280, "only", ["selected.exe"], "mixed")
    assert tun["inbounds"][0]["interface_name"] == TUN_INTERFACE
    assert tun["inbounds"][0]["route_address"] == [
        "0.0.0.0/1", "128.0.0.0/1", "::/0", "1.1.1.1/32", "8.8.8.8/32", "9.9.9.9/32",
    ]
    assert tun["route"]["rules"][2]["invert"]
    assert "selected.exe" in tun["route"]["rules"][2]["process_name"]
    assert tun["route"]["rules"][3]["action"] == "hijack-dns"


def test_stop_waits_for_cleanup_and_suppresses_stale_connected(tmp_path, monkeypatch):
    started = threading.Event()
    cleaned = threading.Event()
    seen = []
    direct = DirectCoordinator(tmp_path / "direct", tmp_path, status=seen.append, log=lambda _: None)
    monkeypatch.setattr(coordinator, "_network_key", lambda: "wifi")

    class NoNotifications:
        def __init__(self, _changed):
            pass

        def close(self):
            pass

    def pending(stack, *args, **kwargs):
        stack.callback(cleaned.set)
        started.set()
        direct._stop.wait(2)
        direct._publish(phase="connected")
        carrier.ensure_active(direct._stop)

    monkeypatch.setattr(coordinator, "NetworkNotifications", NoNotifications)
    monkeypatch.setattr(direct, "_connect_route", pending)
    assert direct.connect(DirectOptions(vpn=False, system_proxy=False))
    assert started.wait(2)
    assert not direct.connect(DirectOptions(vpn=False))
    direct.disconnect()
    assert direct.wait(2) and cleaned.is_set()
    assert direct.status.phase == "idle" and all(status.phase != "connected" for status in seen)
