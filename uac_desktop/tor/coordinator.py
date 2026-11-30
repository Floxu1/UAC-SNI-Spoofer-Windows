"""UAC Tor session coordinator: clean output verification, Autopilot, and ControlPort."""
from __future__ import annotations

import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path

from ..application_settings import ConnectionPreferences
from ..engine import WindowsProxy
from ..pow.coordinator import _physical_uplink_mtu
from ..traffic import loopback_ports
from .binaries import LYREBIRD_EXE, OBFS4PROXY_EXE, SNOWFLAKE_EXE, ensure_tor_binaries, tor_binaries_ready
from .bridges import (
    DEFAULT_SNOWFLAKE_BRIDGES,
    auto_fetch_bridges,
    extract_bridges_from_text,
    load_local_pt_bridges,
    rank_reachable_bridges,
)
from .config import build_torrc, find_pt_binary
from .output import SingBoxRunner, TorOutputError, require_admin, start_tor_mixed_proxy, start_tor_tun
from .probe import quick_tor_ping, verify_http_proxy, verify_tor_exit
from .pt_proxy import TorBridgeProxy
from .runner import TorControlClient, TorProcess
from .store import TorSettings, TorStore


@dataclass(frozen=True)
class TorOptions:
    vpn: bool = False
    routing_mode: str = "bypass"
    processes: tuple[str, ...] = ()
    system_proxy: bool | None = None
    privacy: ConnectionPreferences | None = None


@dataclass(frozen=True)
class TorStatus:
    phase: str = "idle"
    detail: str = ""
    progress: int = 0
    transport: str = ""
    bridge_method: str = ""
    socks_port: int = 0
    http_port: int = 0
    control_port: int = 0
    dns_port: int = 0
    exit_ip: str = ""
    country: str = ""
    is_tor: bool = False
    latency_ms: int = 0
    tx_bytes: int = 0
    rx_bytes: int = 0
    circuit: tuple[str, ...] = ()
    disconnect_failed: bool = False


class _TorCancelled(RuntimeError):
    pass


class TorCoordinator:
    def __init__(
        self,
        directory: Path,
        *,
        status: Callable[[TorStatus], None],
        log: Callable[[str], None],
    ) -> None:
        self.store = TorStore(directory)
        self._report = status
        self._log = log
        self._lock = threading.RLock()
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._refresh_exit = threading.Event()
        self._new_identity_req = threading.Event()
        self._session_vpn: bool | None = None
        self._proxy: WindowsProxy | None = None
        self._control: TorControlClient | None = None
        self._system_proxy_requested = True
        self._status = TorStatus()

    @property
    def status(self) -> TorStatus:
        with self._lock:
            return self._status

    @property
    def active(self) -> bool:
        with self._lock:
            return self._worker is not None

    @property
    def session_vpn(self) -> bool | None:
        with self._lock:
            return self._session_vpn if self._worker is not None else None

    @property
    def system_proxy_enabled(self) -> bool | None:
        proxy = self._proxy
        return proxy.session_enabled if proxy is not None else None

    def set_system_proxy_enabled(self, enabled: bool) -> None:
        with self._lock:
            proxy = self._proxy
            if proxy is None or self._status.phase != "connected" or self._stop.is_set():
                raise RuntimeError("Tor local proxy is not ready.")
            proxy.set_session_enabled(enabled)
            self._system_proxy_requested = enabled

    def request_new_identity(self) -> bool:
        with self._lock:
            if self._status.phase != "connected" or self._control is None:
                return False
            self._new_identity_req.set()
            return True

    def request_exit_refresh(self) -> None:
        with self._lock:
            if self._status.phase == "connected":
                self._refresh_exit.set()

    def clear_cache(self) -> bool:
        if self.active:
            return False
        shutil.rmtree(self.store.directory / "tor-data", ignore_errors=True)
        for path in (self.store.bridges_cache_path, self.store.dns_cache_path):
            path.unlink(missing_ok=True)
        self._log("Tor consensus, bridge cache, and DNS cache cleared")
        return True

    def connect(self, options: TorOptions, *, settings: TorSettings | None = None) -> bool:
        with self._lock:
            if self._worker is not None:
                return False
            self._stop = threading.Event()
            self._refresh_exit.clear()
            self._new_identity_req.clear()
            self._session_vpn = options.vpn
            self._system_proxy_requested = (not options.vpn) if options.system_proxy is None else options.system_proxy
            settings = settings if settings is not None else self.store.settings()
            self._status = TorStatus(phase="starting", progress=5, detail="Starting Tor")
            self._log(f"Tor connecting: transport={settings.transport} ({'VPN' if options.vpn else 'Proxy'})")
            self._worker = threading.Thread(
                target=self._run, args=(options, settings), name="tor-session", daemon=True
            )
            self._report(self._status)
            self._worker.start()
            return True

    def disconnect(self) -> None:
        with self._lock:
            if self._worker is not None:
                if not self._stop.is_set():
                    self._log("Tor disconnecting")
                self._stop.set()
                self._publish(phase="stopping", detail="Closing Tor session")
            elif self._status != TorStatus():
                self._status = TorStatus()
                self._report(self._status)

    def wait(self, timeout: float = 10.0) -> bool:
        with self._lock:
            worker = self._worker
        if worker is None:
            return True
        worker.join(timeout)
        return not worker.is_alive()

    def _publish(self, **changes) -> None:
        with self._lock:
            if self._stop.is_set() and changes.get("phase") != "stopping":
                return
            self._status = replace(self._status, **changes)
            self._report(self._status)

    def _check_stop(self) -> None:
        if self._stop.is_set():
            raise _TorCancelled()

    def _restore_proxy(self, proxy: WindowsProxy) -> None:
        with self._lock:
            self._proxy = None
            proxy.restore_session()

    def _plan_transports(self, settings: TorSettings) -> list[str]:
        if settings.transport != "auto":
            return [settings.transport]
        custom = bool(extract_bridges_from_text(settings.custom_bridges))
        has_lyrebird = bool(find_pt_binary(LYREBIRD_EXE) or find_pt_binary(OBFS4PROXY_EXE))
        has_snowflake = bool(find_pt_binary(SNOWFLAKE_EXE) or has_lyrebird)
        candidates = [
            name for name, available in (
                ("custom", custom),
                ("webtunnel", has_lyrebird),
                ("snowflake", has_snowflake),
                ("obfs4", has_lyrebird),
                ("direct", True),
            )
            if available
        ]
        winner_tr, _ = self.store.autopilot_winner()
        if winner_tr in candidates:
            candidates.remove(winner_tr)
            candidates.insert(0, winner_tr)
        self._log(f"Tor Autopilot plan: {' -> '.join(candidates)}")
        return candidates

    def _filter_reachable(self, mode: str, lines: list[str]) -> list[str]:
        if mode == "snowflake" or len(lines) <= 1:
            return lines
        ranked = rank_reachable_bridges(lines[:30], timeout=2.5, cancel=self._stop)
        if not ranked:
            return []
        dropped = len(lines[:30]) - len(ranked)
        if dropped > 0:
            self._log(f"Tor {mode}: kept {len(ranked)} reachable bridge(s) (filtered {dropped} unreachable)")
        return [line for line, _ms in ranked[:12]]

    def _try_existing_bridges(self, mode: str, settings: TorSettings) -> tuple[list[str], str] | None:
        for source_name, raw_lines in (
            ("user", extract_bridges_from_text(settings.custom_bridges, mode)),
            ("cache", self.store.cached_bridges(mode)),
        ):
            if raw_lines and (live := self._filter_reachable(mode, raw_lines)):
                return live, source_name
        return None

    def _fetch_bridge_pool(self, mode: str, settings: TorSettings) -> tuple[list[str], str]:
        self._publish(phase="fetching", progress=12, detail=f"Auto-fetching {mode} bridges")
        res = auto_fetch_bridges(
            mode,
            source=settings.bridge_source,
            custom_relay=settings.bridge_relay_url,
            upstream_proxy=settings.upstream_proxy,
            data_dir=self.store.directory.parent,
            last_winner=self.store.last_winner_method(),
            dns_cache=self.store.load_dns_cache(),
            save_dns_cache=self.store.save_dns_cache,
            cancel=self._stop,
            log=self._log,
        )
        self._check_stop()
        pool = list(res.bridges) if res.ok else []
        if mode in ("obfs4", "snowflake"):
            pool.extend(b for b in load_local_pt_bridges(mode) if b not in pool)
        if mode == "snowflake":
            pool.extend(b for b in DEFAULT_SNOWFLAKE_BRIDGES if b not in pool)
        if not pool:
            return [], ""
        chosen = (self._filter_reachable(mode, pool) if mode in ("webtunnel", "obfs4") else pool) or pool[:12]
        self.store.save_cached_bridges(mode, chosen, res.method or "auto", res.source or "auto")
        return chosen, (res.source or res.method or "auto")

    def _resolve_bridges_for(self, mode: str, settings: TorSettings, *, force_fresh: bool = False) -> tuple[list[str], str]:
        if mode == "direct":
            return [], "direct"
        if mode == "custom":
            lines = extract_bridges_from_text(settings.custom_bridges)
            if not lines:
                raise RuntimeError("No valid custom bridge lines configured")
            return (self._filter_reachable("custom", lines) or lines), "custom"
        if not force_fresh:
            if existing := self._try_existing_bridges(mode, settings):
                return existing
        bridges, tag = self._fetch_bridge_pool(mode, settings)
        if bridges:
            return bridges, tag
        if mode == "snowflake":
            return list(DEFAULT_SNOWFLAKE_BRIDGES), "builtin"
        cached = self.store.cached_bridges(mode, max_age_s=0)
        return cached, ("cache" if cached else "")

    def _setup_output(
        self,
        active: ExitStack,
        work_dir: Path,
        settings: TorSettings,
        options: TorOptions,
        ports: tuple[int, int, int, int],
        pt_proxy_port: int,
    ) -> tuple[int, int, SingBoxRunner | None, SingBoxRunner | None]:
        socks_port, http_port, _control_port, dns_port = ports
        if options.vpn:
            try:
                tun_runner = start_tor_tun(
                    work_dir, settings, socks_port=socks_port, dns_port=dns_port,
                    processes=options.processes, uplink_mtu=_physical_uplink_mtu(),
                    cancel=self._stop, log=self._log, privacy=options.privacy, proxy_port=0,
                )
            except TorOutputError:
                self._check_stop()
                raise
            active.callback(tun_runner.close)
            return socks_port, http_port, tun_runner, None

        need_mixed = (
            bool(options.processes)
            or settings.routing_mode == "only"
            or settings.iran_direct
            or bool(settings.domains_direct)
            or bool(settings.ips_direct)
        )
        if need_mixed:
            mixed_port, = loopback_ports(1, exclude=(*ports, pt_proxy_port))
            mixed_runner = start_tor_mixed_proxy(
                work_dir, settings, listen_port=mixed_port, socks_port=socks_port,
                processes=options.processes, cancel=self._stop, log=self._log,
            )
            active.callback(mixed_runner.close)
            ok_http, detail_http = verify_http_proxy(mixed_port, timeout=12.0)
            if not ok_http:
                raise RuntimeError(f"Tor HTTPS proxy verification failed: {detail_http}")
            self._log(f"Tor mixed proxy verified on 127.0.0.1:{mixed_port} ({detail_http})")
            return mixed_port, mixed_port, None, mixed_runner

        ok_native, detail_native = verify_http_proxy(http_port, timeout=12.0)
        if not ok_native:
            raise RuntimeError(f"Tor native HTTPS proxy verification failed: {detail_native}")
        self._log(f"Tor native HTTP tunnel verified on 127.0.0.1:{http_port} ({detail_native})")
        return socks_port, http_port, None, None

    def _run_session_once(
        self,
        binary: Path,
        data_dir: Path,
        work_dir: Path,
        settings: TorSettings,
        options: TorOptions,
        transports: list[str],
    ) -> str:
        with ExitStack() as active:
            pt_proxy_port = 0
            if not settings.upstream_proxy:
                pt_proxy = TorBridgeProxy(
                    dns_cache=self.store.load_dns_cache(),
                    save_dns_cache=self.store.save_dns_cache,
                    log=self._log,
                )
                pt_proxy_port = pt_proxy.start()
                active.callback(pt_proxy.close)
                self._log(f"Tor PT DNS/Bypass proxy ready on 127.0.0.1:{pt_proxy_port}")

            tor_proc, control, chosen_transport, bridge_method, ports = self._bootstrap_any(
                active, binary, data_dir, work_dir, settings, transports, pt_proxy_port=pt_proxy_port
            )
            socks_port, _http_port, control_port, dns_port = ports
            self._control = control
            active.callback(lambda: setattr(self, "_control", None))

            self._publish(phase="checking", progress=92, detail="Verifying Tor exit & HTTPS proxy")
            exit_info = verify_tor_exit(socks_port, control=control, timeout=16.0)
            self._check_stop()
            if not exit_info.ok:
                raise RuntimeError(f"Tor bootstrapped but exit verification failed: {exit_info.detail}")
            self.store.save_autopilot_winner(chosen_transport, bridge_method)

            proxy_socks_port, proxy_http_port, tun_runner, mixed_runner = self._setup_output(
                active, work_dir, settings, options, ports, pt_proxy_port
            )
            proxy = WindowsProxy(self._log)
            active.callback(self._restore_proxy, proxy)
            proxy.bind_session(
                proxy_socks_port, proxy_http_port, enabled=self._system_proxy_requested, tun=options.vpn
            )
            if not options.vpn and self._system_proxy_requested and not proxy.session_enabled:
                raise RuntimeError("Windows system proxy could not be enabled for Tor")
            self._proxy = proxy
            self._check_stop()

            circuit = tuple(control.circuit_path())
            self._publish(
                phase="connected", progress=100,
                detail="Tor connected" + (" (Verified Tor exit)" if exit_info.is_tor else ""),
                transport=chosen_transport, bridge_method=bridge_method,
                socks_port=proxy_socks_port, http_port=proxy_http_port,
                control_port=control_port, dns_port=dns_port,
                exit_ip=exit_info.ip, country=exit_info.country,
                is_tor=exit_info.is_tor, latency_ms=exit_info.latency_ms, circuit=circuit,
            )
            self._log(
                f"Tor connected via {chosen_transport} ({bridge_method or 'direct'}) "
                f"exit={exit_info.ip} ({exit_info.country or '?'}) {exit_info.latency_ms}ms"
            )
            return self._monitor(tor_proc, control, tun_runner, mixed_runner, socks_port)

    def _run(self, options: TorOptions, settings: TorSettings) -> None:
        final = TorStatus()
        stop_error = None
        try:
            if options.vpn:
                require_admin()
            if not tor_binaries_ready():
                self._publish(phase="starting", progress=8, detail="Downloading & verifying Tor core")
            binary = ensure_tor_binaries(proxy=settings.upstream_proxy, cancel=self._stop, log=self._log)
            self._check_stop()
            data_dir = self.store.directory / "tor-data"
            data_dir.mkdir(parents=True, exist_ok=True)
            transports = self._plan_transports(settings)

            with tempfile.TemporaryDirectory(prefix="session-", dir=self.store.directory) as session_dir:
                work_dir = Path(session_dir)
                retries = 0
                while True:
                    self._check_stop()
                    drop_reason = self._run_session_once(binary, data_dir, work_dir, settings, options, transports)
                    if not settings.auto_reconnect or retries >= 2:
                        raise RuntimeError(drop_reason)
                    retries += 1
                    self._log(f"Tor reconnecting ({retries}/2): {drop_reason}")
                    self._publish(phase="starting", progress=10, detail=f"Reconnecting Tor: {drop_reason}")
                    self._stop.wait(2.0)
        except _TorCancelled:
            pass
        except Exception as exc:
            if self._stop.is_set():
                stop_error = exc
                self._log(f"Tor disconnect error: {exc}")
            else:
                final = TorStatus(phase="error", detail=str(exc))
                self._log(f"Tor failed: {exc}")
        finally:
            self._finalize_worker(final, stop_error)

    def _finalize_worker(self, final: TorStatus, stop_error: Exception | None) -> None:
        with self._lock:
            if self._stop.is_set():
                self._log("Tor stopped")
                self._status = (
                    TorStatus(phase="error", detail=str(stop_error), disconnect_failed=True)
                    if stop_error is not None else TorStatus()
                )
            else:
                self._status = final
            self._worker = None
            self._report(self._status)

    def _try_one_bootstrap(
        self,
        active: ExitStack,
        binary: Path,
        data_dir: Path,
        work_dir: Path,
        settings: TorSettings,
        mode: str,
        bridges: list[str],
        method: str,
        use_proxy_port: int,
        pt_proxy_port: int,
        attempt_label: str,
    ):
        ports = self._allocate_ports(settings, exclude=(pt_proxy_port,) if pt_proxy_port else ())
        socks_port, http_port, control_port, dns_port = ports
        stamp = int(time.monotonic() * 1000)
        cookie_path = work_dir / f"cookie-{stamp}"
        torrc_path = work_dir / f"torrc-{stamp}"
        torrc_path.write_text(
            build_torrc(
                settings, data_dir=data_dir, cookie_path=cookie_path,
                socks_port=socks_port, http_port=http_port, control_port=control_port, dns_port=dns_port,
                bridges=bridges, transport_mode=mode, pt_proxy_port=use_proxy_port,
            ),
            encoding="utf-8",
        )
        budget = max(float(settings.bootstrap_timeout_s), 90.0) if mode == "snowflake" else float(settings.bootstrap_timeout_s)
        self._publish(phase="bootstrapping", progress=15, detail=f"Bootstrapping Tor ({mode})",
                      transport=mode, bridge_method=method)
        self._log(f"Tor attempt {attempt_label}: transport={mode} bridges={len(bridges)} source={method} budget={int(budget)}s")

        def on_boot(pct: int, _tag: str, summary: str) -> None:
            self._publish(phase="bootstrapping", progress=min(90, 15 + int(pct * 0.75)),
                          detail=f"{mode}: {pct}% · {summary}")

        with ExitStack() as attempt:
            proc = TorProcess(binary, torrc_path, work_dir, on_log=self._log, on_bootstrap=on_boot)
            attempt.callback(proc.close)
            if proc.wait_bootstrapped(budget, self._stop, stall_fail_s=float(settings.stall_fail_s)):
                self._check_stop()
                control = TorControlClient(control_port, cookie_path)
                active.enter_context(attempt.pop_all())
                return proc, control, ports, ""
            self._check_stop()
            return None, None, ports, (proc.last_error or f"{mode} did not bootstrap within {int(budget)}s")

    @staticmethod
    def _sub_plans_for(mode: str, pt_proxy_port: int) -> list[tuple[bool, int]]:
        if mode == "snowflake":
            return [(False, pt_proxy_port), (False, 0)]
        if mode in ("webtunnel", "obfs4"):
            return [(False, pt_proxy_port), (True, pt_proxy_port)]
        return [(False, pt_proxy_port)]

    def _bootstrap_mode(
        self,
        active: ExitStack,
        binary: Path,
        data_dir: Path,
        work_dir: Path,
        settings: TorSettings,
        mode: str,
        attempt_label: str,
        pt_proxy_port: int,
        tried_sets: set[tuple],
    ):
        last_error = ""
        for force_fresh, use_proxy_port in self._sub_plans_for(mode, pt_proxy_port):
            self._check_stop()
            bridges, method = self._resolve_bridges_for(mode, settings, force_fresh=force_fresh)
            if mode != "direct" and not bridges:
                self._log(f"Tor skipping {mode}: no bridges available")
                return None, last_error
            sig = (mode, use_proxy_port, *sorted(bridges))
            if mode != "direct" and sig in tried_sets:
                continue
            tried_sets.add(sig)
            proc, control, ports, err = self._try_one_bootstrap(
                active, binary, data_dir, work_dir, settings, mode, bridges, method,
                use_proxy_port, pt_proxy_port, attempt_label,
            )
            if proc is not None and control is not None:
                return (proc, control, mode, method, ports), ""
            last_error = err
            self._log(f"Tor attempt {mode} ({method}) failed: {last_error}")
            if mode in ("webtunnel", "obfs4") and method not in ("cache", "user"):
                break
        return None, last_error

    def _bootstrap_any(
        self,
        active: ExitStack,
        binary: Path,
        data_dir: Path,
        work_dir: Path,
        settings: TorSettings,
        transports: list[str],
        *,
        pt_proxy_port: int = 0,
    ):
        last_error = "No Tor transport succeeded"
        tried_sets: set[tuple] = set()
        for idx, mode in enumerate(transports, 1):
            result, err = self._bootstrap_mode(
                active, binary, data_dir, work_dir, settings, mode,
                f"{idx}/{len(transports)}", pt_proxy_port, tried_sets,
            )
            if result is not None:
                return result
            if err:
                last_error = err
        raise RuntimeError(last_error)

    @staticmethod
    def _allocate_ports(settings: TorSettings, *, exclude: tuple[int, ...] = ()) -> tuple[int, int, int, int]:
        chosen = [settings.socks_port, settings.http_port, settings.control_port, settings.dns_port]
        needed = sum(1 for p in chosen if p == 0)
        excl = tuple(p for p in (*chosen, *exclude) if p > 0)
        auto = list(loopback_ports(needed, exclude=excl)) if needed else []
        out = [p if p > 0 else auto.pop(0) for p in chosen]
        return out[0], out[1], out[2], out[3]

    def _handle_newnym(self, control: TorControlClient, socks_port: int) -> None:
        try:
            if not control.new_identity():
                return
            self._log("Tor New Identity (NEWNYM) signal sent")
            self._stop.wait(1.5)
            info = verify_tor_exit(socks_port, control=control, timeout=12.0)
            if info.ok:
                self._publish(
                    exit_ip=info.ip, country=info.country, is_tor=info.is_tor,
                    latency_ms=info.latency_ms, circuit=tuple(control.circuit_path()),
                )
                self._log(f"Tor new exit IP: {info.ip} ({info.country or '?'})")
        except Exception as exc:
            self._log(f"Tor New Identity failed: {exc}")

    def _handle_exit_refresh(self, control: TorControlClient, socks_port: int) -> None:
        info = verify_tor_exit(socks_port, control=control, timeout=10.0)
        if info.ok:
            self._publish(
                exit_ip=info.ip, country=info.country, is_tor=info.is_tor,
                latency_ms=info.latency_ms, circuit=tuple(control.circuit_path()),
            )

    @staticmethod
    def _helper_drop_reason(tor_proc: TorProcess, tun_runner, mixed_runner) -> str:
        if not tor_proc.running():
            return tor_proc.last_error or "Tor process exited unexpectedly"
        if tun_runner is not None and not tun_runner.running():
            return "Tor TUN helper stopped unexpectedly"
        if mixed_runner is not None and not mixed_runner.running():
            return "Tor proxy helper stopped unexpectedly"
        return ""

    def _poll_monitor_requests(self, control: TorControlClient, socks_port: int) -> None:
        if self._new_identity_req.is_set():
            self._new_identity_req.clear()
            self._handle_newnym(control, socks_port)
        if self._refresh_exit.is_set():
            self._refresh_exit.clear()
            self._handle_exit_refresh(control, socks_port)

    def _poll_monitor_telemetry(
        self, control: TorControlClient, socks_port: int, next_stats: float, next_ping: float
    ) -> tuple[float, float]:
        now = time.monotonic()
        if now >= next_stats:
            if counts := control.traffic():
                self._publish(tx_bytes=counts[0], rx_bytes=counts[1])
            next_stats = now + 2.0
        if now >= next_ping:
            if (ms := quick_tor_ping(socks_port, timeout=8.0)) > 0:
                self._publish(latency_ms=ms, circuit=tuple(control.circuit_path()))
            next_ping = now + 30.0
        return next_stats, next_ping

    def _monitor(
        self,
        tor_proc: TorProcess,
        control: TorControlClient,
        tun_runner: SingBoxRunner | None,
        mixed_runner: SingBoxRunner | None,
        socks_port: int,
    ) -> str:
        next_stats = time.monotonic() + 1.0
        next_ping = time.monotonic() + 25.0
        while not self._stop.is_set():
            if reason := self._helper_drop_reason(tor_proc, tun_runner, mixed_runner):
                return reason
            self._poll_monitor_requests(control, socks_port)
            next_stats, next_ping = self._poll_monitor_telemetry(control, socks_port, next_stats, next_ping)
            self._stop.wait(0.25)
        raise _TorCancelled()
