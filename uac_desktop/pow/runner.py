"""Subprocess runner for the aether outer leg (Windows port of AetherNative).

The same Rust core as Android, driven through its CLI instead of JNI:

- ``prepare_identity`` / ``renew_certificate`` run ``aether --prepare-only``
  (provision key/cert, print JSON, exit) — mirrors ``AetherNative.prepare``.
- ``AetherProcess`` runs ``aether`` with env vars mapped from the mobile
  ``chainOuterJson`` payload and watches TCP readiness of the chain SOCKS
  port — mirrors ``AetherNative.startProxy`` + ``awaitOuterProxy``.
- stderr (env_logger) is streamed line-by-line to the coordinator so the
  connect-steps card sees the same ``Key:`` / ``Cert:`` / ``Scanning`` /
  ``Rejected`` / ``Accepted`` lines as mobile ``lastLog()``.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

from .config import (
    CHAIN_SOCKS_PORT,
    KEY_FETCHES,
    KEY_FETCHES_WITH_APP_ECH,
    KEY_FETCH_IDLE_TIMEOUT_S,
    KEY_FETCH_TIMEOUT_S,
    chain_outer_json,
    uses_mci_firewall,
)

LogCallback = Callable[[str], None]


def find_aether_binary() -> Path | None:
    from ..paths import BIN

    candidates = [
        BIN / "aether.exe",
        Path(__file__).resolve().parent.parent.parent / "bin" / "aether.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def json_to_env(payload: dict) -> dict[str, str]:
    """Map a mobile chainOuterJson payload onto aether CLI env vars."""
    env: dict[str, str] = {}
    if payload.get("config_path"):
        env["AETHER_CONFIG"] = str(payload["config_path"])
    protocol = str(payload.get("protocol", "masque")).lower()
    env["AETHER_PROTOCOL"] = {
        "wireguard": "wg",
        "gool": "gool",
    }.get(protocol, "masque")
    if payload.get("listen"):
        env["AETHER_SOCKS"] = str(payload["listen"])
    if payload.get("scan_mode"):
        env["AETHER_SCAN"] = str(payload["scan_mode"])
    ip_scan = str(payload.get("ip_scan", "")).lower()
    if ip_scan in ("v4", "v6", "both"):
        env["AETHER_IP"] = ip_scan
    if payload.get("obfuscation_profile"):
        env["AETHER_NOIZE"] = str(payload["obfuscation_profile"])
    if str(payload.get("masque_transport", "")).lower() == "h2":
        env["AETHER_MASQUE_HTTP2"] = "1"
    if payload.get("h2_fragmentation"):
        env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
    # Mobile PowCoreConfig.chainOuterJson tuning switches. The CLI reads
    # AETHER_QUIC_TUNED=1; the three H2 switches are "1"/"0" (default on).
    if payload.get("quic_tuned"):
        env["AETHER_QUIC_TUNED"] = "1"
    for key, name in (
        ("h2_large_windows", "AETHER_MASQUE_H2_LARGE_WINDOWS"),
        ("h2_socket_tuning", "AETHER_MASQUE_H2_SOCKET_TUNING"),
        ("h2_speed_pick", "AETHER_MASQUE_H2_SPEED_PICK"),
    ):
        if key in payload:
            env[name] = "1" if payload.get(key) else "0"
    api_camo = str(payload.get("api_camo", "") or "").strip().lower()
    if api_camo in KEY_FETCHES:
        env["AETHER_API_CAMO"] = api_camo
    relay = str(payload.get("api_relay", "") or "").strip()
    if relay:
        # Relay URL list for the core's relay key route (auto + relay).
        env["AETHER_API_RELAY"] = relay
    discovery = str(payload.get("endpoint_discovery", "") or "").strip().lower()
    if discovery in ("cache", "fresh", "clean", "saved"):
        env["AETHER_DISCOVERY"] = discovery
    if payload.get("endpoint_cache_path"):
        env["AETHER_MASQUE_CACHE"] = str(payload["endpoint_cache_path"])
    for key in (
        "log_level", "perf_profile", "tls_curve_preset", "dns_servers",
        "route_block", "route_direct", "routes_file", "team",
        "access_client_id", "access_client_secret", "access_token", "access_email",
    ):
        value = payload.get(key)
        if value not in (None, ""):
            env["AETHER_" + key.upper()] = str(value)
    if payload.get("gateway"):
        env["AETHER_GATEWAY"] = "1"
    if payload.get("renew_masque"):
        env["AETHER_RENEW_CERT"] = "1"
    return env


def _app_ech_env(data_dir: Path, api_camo: str, on_log: LogCallback | None = None) -> dict[str, str]:
    """AETHER_API_ECH for the core's ECH-DoH key route (modes auto and doh).

    The key comes from ``ech_keys.prefetch_pow_key`` (cache in
    ``data_dir/ech_keys.json``). A fresh cached key is returned at once and
    refreshed in the background. Without one the request is not held back:
    the refresh runs in the background for next time and the core is told
    (AETHER_API_DOH=1) to race DoH-by-IP / Shecan / UDP itself, alongside its
    clean-edge probe. Never raises.
    """
    if str(api_camo or "").strip().lower() not in KEY_FETCHES_WITH_APP_ECH:
        return {}

    def _log(message: str) -> None:
        if on_log is None:
            return
        text = str(message)
        if text.startswith("ECH KEY: "):
            text = text[len("ECH KEY: "):]
        try:
            on_log(f"Key: ECH-DoH key list: {text}")
        except Exception:
            pass

    try:
        from .. import ech_keys

        cache = ech_keys.EchKeyCache(Path(data_dir) / "ech_keys.json")
        key, source = ech_keys.prefetch_pow_key(cache, log=_log, block=False)
    except Exception as exc:
        _log(f"prefetch error {type(exc).__name__}: {exc}")
        key, source = "", ""
    if key:
        _log(f"handing the core an ECHConfigList ({source}) for the ECH-DoH route")
        return {"AETHER_API_ECH": key}
    _log("no app key yet; the core races DoH 8.8.8.8/8.8.4.4, Shecan and UDP itself")
    return {"AETHER_API_DOH": "1"}


def _write_pow_config(payload: dict) -> Path:
    # Each process owns its input, including parallel and replacement legs.
    data_dir = Path(payload["config_path"]).parent
    data_dir.mkdir(parents=True, exist_ok=True)
    config = dict(payload)
    config.pop("api_relay", None)  # Existing Windows transport option consumed from the environment.
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=data_dir, prefix="pow-session-", suffix=".json", delete=False
    ) as stream:
        path = Path(stream.name)
        try:
            json.dump(config, stream)
        except Exception:
            stream.close()
            path.unlink(missing_ok=True)
            raise
    return path


def _prepare_args(binary: Path, payload: dict, renew: bool) -> list[str]:
    args = [str(binary), "--prepare-only"]
    if renew:
        args.append("--renew-cert")
    if payload.get("api_camo"):
        args += ["--api-camo", str(payload["api_camo"])]
    return args


def _drain_pipe(stream, sink: list[str], on_line: LogCallback | None = None) -> None:
    """Read a child pipe to EOF so the child can never block on a full pipe."""
    try:
        for line in stream:
            sink.append(line)
            if on_line is not None:
                text = line.strip()
                if text:
                    try:
                        on_line(text)
                    except Exception:
                        pass
    except Exception:
        pass


def prepare_identity(
    data_dir: Path,
    settings,
    protocol: str = "masque",
    renew: bool = False,
    timeout: float = KEY_FETCH_TIMEOUT_S,
    on_log: LogCallback | None = None,
    stop: threading.Event | None = None,
    api_camo: str | None = None,
    idle_timeout: float = KEY_FETCH_IDLE_TIMEOUT_S,
) -> dict:
    """Provision key/cert via ``aether --prepare-only``. Returns addresses JSON.

    Both child pipes are drained on background threads while the child runs.
    (The old loop only polled and read the pipes after exit; aether's
    env_logger fills the ~4 KB Windows pipe during the key race, then blocks
    on its next write and the request hung until the timeout with no log.)
    The core's ``Key:`` / ``Cert:`` progress lines are written to
    ``aether-core.log``, not stderr, on Windows: that file is tailed live and
    forwarded to ``on_log`` the same way the outer leg does.

    Mobile parity: there is no overall budget. The request keeps running while
    the core still produces output (stdout, stderr or ``aether-core.log``);
    it is abandoned after ``idle_timeout`` seconds without any output, and
    ``timeout`` is only a generous safety cap.
    """
    from .config import cert_renew_json, key_request_json

    binary = find_aether_binary()
    if binary is None:
        raise RuntimeError("aether.exe is missing from the app bin folder")
    raw = cert_renew_json(data_dir, settings) if renew else key_request_json(
        data_dir, settings, protocol
    )
    payload = json.loads(raw)
    if api_camo:
        payload["api_camo"] = api_camo
    env = dict(os.environ)
    env.update(json_to_env(payload))
    env["AETHER_PREPARE_ONLY"] = "1"
    if not env.get("AETHER_API_ECH"):
        env.update(_app_ech_env(data_dir, env.get("AETHER_API_CAMO", ""), on_log))
    if renew:
        env["AETHER_RENEW_CERT"] = "1"
    args = _prepare_args(binary, payload, renew)

    last_activity = [time.monotonic()]

    def _progress(line: str) -> None:
        last_activity[0] = time.monotonic()
        if on_log is not None:
            on_log(line)

    tail_stop = threading.Event()
    tail_thread: threading.Thread | None = None
    config_path = str(payload.get("config_path") or "")
    if config_path:
        core_log = Path(config_path).parent / "aether-core.log"
        start_offset = core_log.stat().st_size if core_log.exists() else 0
        tail_thread = threading.Thread(
            target=follow_core_log,
            args=(core_log, tail_stop, _progress, start_offset),
            name="pow-prepare-core-log",
            daemon=True,
        )
        tail_thread.start()

    try:
        session_config = _write_pow_config(payload)
        try:
            process = subprocess.Popen(
                [*args, "--pow-config", str(session_config)],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except BaseException:
            session_config.unlink(missing_ok=True)
            raise
    except BaseException:
        tail_stop.set()
        raise
    out_lines: list[str] = []
    err_lines: list[str] = []

    def _progress_quiet(_line: str) -> None:
        last_activity[0] = time.monotonic()

    readers = [
        threading.Thread(target=_drain_pipe, args=(process.stdout, out_lines, _progress_quiet), daemon=True,
                         name="pow-prepare-stdout"),
        threading.Thread(target=_drain_pipe, args=(process.stderr, err_lines, _progress), daemon=True,
                         name="pow-prepare-stderr"),
    ]
    for reader in readers:
        reader.start()

    def _finish(kill: bool) -> None:
        if kill and process.poll() is None:
            try:
                process.kill()
            except Exception:
                pass
        try:
            process.wait(timeout=5)
        except Exception:
            pass
        for reader in readers:
            reader.join(timeout=2)
        # Let the tail pick up the last lines the core flushed before exit.
        if tail_thread is not None:
            time.sleep(0.3)
            tail_stop.set()
            tail_thread.join(timeout=2)
        session_config.unlink(missing_ok=True)

    deadline = time.monotonic() + timeout
    while process.poll() is None:
        if stop is not None and stop.is_set():
            _finish(kill=True)
            raise RuntimeError("stopped")
        now = time.monotonic()
        if now >= deadline:
            _finish(kill=True)
            raise RuntimeError(f"key request timed out after {int(timeout)}s")
        if idle_timeout and now - last_activity[0] >= idle_timeout:
            _finish(kill=True)
            raise RuntimeError(f"key request made no progress for {int(idle_timeout)}s")
        time.sleep(0.1)
    _finish(kill=False)
    stdout = "".join(out_lines)
    stderr = "".join(err_lines)
    if process.returncode != 0:
        tail = [line for line in stderr.strip().splitlines() if line.strip()]
        detail = tail[-1][:300] if tail else f"exit {process.returncode}"
        raise RuntimeError(f"key request failed: {detail}")
    for line in stdout.splitlines()[::-1]:
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                result = json.loads(line)
                if "ipv4" in result:
                    return result
            except ValueError:
                continue
    raise RuntimeError("key request produced no addresses")


def core_message(line: str) -> str:
    """Drop the ``HH:MM:SS  `` prefix aether writes in ``aether-core.log``."""
    text = (line or "").strip()
    if len(text) >= 10 and text[2] == ":" and text[5] == ":" and text[8:10] == "  ":
        return text[10:].strip()
    return text


def follow_core_log(
    path: Path, stop: threading.Event, callback: LogCallback, start_offset: int | None = None
) -> None:
    """Stream new ``record_log`` lines. Those never reach stderr on Windows."""
    if start_offset is not None:
        offset = start_offset
    else:
        offset = path.stat().st_size if path.exists() else 0
    pending = ""
    while True:
        final_read = stop.is_set()
        if not path.exists():
            if final_read:
                break
            stop.wait(0.2)
            continue
        try:
            size = path.stat().st_size
        except OSError:
            if final_read:
                break
            stop.wait(0.2)
            continue
        if size < offset:
            offset = 0
        if size == offset:
            if final_read:
                break
            stop.wait(0.2)
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(offset)
                chunk = handle.read()
                offset = handle.tell()
        except OSError:
            if final_read:
                break
            stop.wait(0.2)
            continue
        pending += chunk
        while "\n" in pending:
            line, pending = pending.split("\n", 1)
            message = core_message(line)
            if not message:
                continue
            try:
                callback(message)
            except Exception:
                pass
        if final_read:
            break
    if pending.strip():
        message = core_message(pending)
        if message:
            try:
                callback(message)
            except Exception:
                pass


def tcp_accepts(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class AetherProcess:
    """Owns one aether outer-leg subprocess."""

    def __init__(self, on_log: LogCallback | None = None) -> None:
        self._on_log = on_log
        self._process: subprocess.Popen | None = None
        self._config: Path | None = None
        self._ready = threading.Event()
        self._verified_h2_peer = ""
        self._reader: threading.Thread | None = None
        self._tail: threading.Thread | None = None
        self._tail_stop = threading.Event()
        self._lock = threading.Lock()
        self._traffic = (0, 0)
        from collections import deque

        self.recent_lines: deque = deque(maxlen=12)
        self._last_returncode = None
        self._failure_detail = ""

    @property
    def running(self) -> bool:
        with self._lock:
            process = self._process
        return process is not None and process.poll() is None

    def traffic_snapshot(self):
        with self._lock:
            return self._process, self._traffic

    def start(
        self, outer_json: str, extra_env: dict | None = None, tail_core_log: bool = True
    ) -> None:
        binary = find_aether_binary()
        if binary is None:
            raise RuntimeError("aether.exe is missing from the app bin folder")
        self.stop()
        payload = json.loads(outer_json)
        env = dict(os.environ)
        env.update(json_to_env(payload))
        env["AETHER_SCAN_ONCE"] = "1"
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})
        forced_peer = (extra_env or {}).get("AETHER_MASQUE_H2_PEER")
        if forced_peer:
            payload["forced_peer"] = forced_peer
        config_path = str(payload.get("config_path") or "")
        core_log = Path(config_path).parent / "aether-core.log" if config_path and tail_core_log else None
        offset = 0
        if core_log is not None:
            try:
                offset = core_log.stat().st_size
            except OSError:
                pass
        session_config = _write_pow_config(payload)
        try:
            process = subprocess.Popen(
                [str(binary), "--pow-config", str(session_config)],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except BaseException:
            session_config.unlink(missing_ok=True)
            raise
        try:
            from ..process_win import attach_kill_on_close_job, register_helper_pid
            register_helper_pid(process.pid)
            attach_kill_on_close_job(process)
        except Exception:
            pass
        with self._lock:
            self._ready.clear()
            self._verified_h2_peer = ""
            self._traffic = (0, 0)
            self._failure_detail = ""
            self.recent_lines.clear()
            self._last_returncode = None
            self._process = process
            self._config = session_config
        self._reader = threading.Thread(
            target=self._drain, args=(process,), name="pow-aether-log", daemon=True
        )
        self._reader.start()
        if core_log is not None:
            self._tail_stop.clear()
            self._tail = threading.Thread(
                target=follow_core_log,
                args=(core_log, self._tail_stop, self._deliver, offset),
                name="pow-aether-core-log",
                daemon=True,
            )
            self._tail.start()

    def exit_detail(self) -> str:
        """Why the outer leg is gone: exit code + its last meaningful log line."""
        with self._lock:
            process = self._process
        code = process.poll() if process is not None else self._last_returncode
        last = self._failure_detail
        for line in reversed(tuple(self.recent_lines)) if not last else ():
            text = line.strip()
            if text and not text.lower().startswith(("debug", "trace")):
                last = text
                break
        parts = []
        if code is not None:
            parts.append(f"exit code {code}" + (f" (0x{code & 0xFFFFFFFF:08X})" if code < 0 or code > 255 else ""))
        if last:
            parts.append(f"last: {last[:160]}")
        return "; ".join(parts) or "no output"

    def _deliver(self, line: str) -> None:
        try:
            self.recent_lines.append(line)
        except Exception:
            pass
        callback = self._on_log
        if callback is None:
            return
        try:
            callback(line)
        except Exception:
            pass

    def _drain(self, process: subprocess.Popen) -> None:
        try:
            assert process.stderr is not None
            for line in process.stderr:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("AETHER_EVENT "):
                    event = json.loads(line.removeprefix("AETHER_EVENT "))
                    if event.get("type") == "traffic":
                        tx, rx = event.get("tx"), event.get("rx")
                        if type(tx) is int and type(rx) is int and min(tx, rx) >= 0:
                            with self._lock:
                                if process is self._process:
                                    self._traffic = tx, rx
                        continue
                    message = event.get("message")
                    saved = "Saved clean HTTP/2 address "
                    if event.get("type") == "log" and isinstance(message, str) and message.startswith(saved):
                        with self._lock:
                            if process is self._process:
                                self._verified_h2_peer = message.removeprefix(saved).strip()
                    if event.get("type") == "status":
                        status = event.get("status")
                        with self._lock:
                            if process is not self._process:
                                continue
                            if status == "connected":
                                self._ready.set()
                            elif status == "failed":
                                self._failure_detail = str(event.get("detail") or "Native connection failed")
                        if status == "failed":
                            self._deliver(f"Aether failed: {self._failure_detail}")
                    continue
                self._deliver(line)
        except (OSError, ValueError):
            self._deliver("Aether event stream ended unexpectedly")

    def verified_h2_profile(self) -> tuple[str, dict] | None:
        with self._lock:
            peer = self._verified_h2_peer
            path = self._config
            if not peer or not path or not self._ready.is_set():
                return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if payload.get("protocol") == "masque" and payload.get("masque_transport") == "h2":
            return peer, payload
        return None

    def wait_ready(self, port: int, budget_ms: int, stop: threading.Event) -> bool:
        deadline = time.monotonic() + budget_ms / 1000.0
        while time.monotonic() < deadline:
            if stop.is_set():
                return False
            if not self.running:
                return False
            if self._ready.is_set():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                        sock.sendall(b"\x05\x01\x00")
                        with sock.makefile("rb") as reply:
                            if reply.read(2) == b"\x05\x00" and self.running and not stop.is_set():
                                return True
                except OSError:
                    pass
            stop.wait(0.25)
        return False

    def stop(self) -> bool:
        with self._lock:
            process = self._process
            self._process = None
            config, self._config = self._config, None
            self._ready.clear()
        if process is None:
            self._tail_stop.set()
            return True
        pid = getattr(process, "pid", None)
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
        except Exception:
            pass
        if pid:
            try:
                from ..process_win import kill_process_tree, unregister_helper_pid
                kill_process_tree(pid)
                unregister_helper_pid(pid)
            except Exception:
                pass
        if config is not None:
            config.unlink(missing_ok=True)
        reader = self._reader
        self._reader = None
        if reader is not None and reader.is_alive():
            reader.join(timeout=2)
        self._tail_stop.set()
        tail = self._tail
        self._tail = None
        if tail is not None and tail.is_alive():
            tail.join(timeout=1)
        return process.poll() is not None
