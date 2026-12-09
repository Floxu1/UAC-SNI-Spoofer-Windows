"""Run an isolated, read-only CONNECT-IP comparison on a verified H2 gateway."""

from __future__ import annotations

import ipaddress
import json
import subprocess
import threading
from pathlib import Path

from .direct.output import DIRECT_NATIVE
from .direct.store import DirectStore, H2_OPTIONS
from .paths import DATA_DIR
from .pow.config import identity_path
from .pow.coordinator import detect_network
from .pow.runner import find_aether_binary


def resolve_probe_route(engine, coordinator):
    network, _ = detect_network()
    profile = coordinator.sni_probe_profile(network)
    if not profile and engine == "pow":
        cached = DirectStore(DATA_DIR / "direct").find_profile(network, sources=("pow",))
        if cached:
            profile = (cached.peer, {**cached.options, "config_path": str(identity_path(DATA_DIR / "pow"))})
    if not profile:
        return None
    peer, settings = profile
    host, sep, port = peer.rpartition(":")
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        valid = sep and 0 < int(port) <= 65535
    except ValueError:
        return None
    if not valid:
        return None
    path = Path(settings.get("masque_config_path") or settings["config_path"])
    binary = find_aether_binary() if engine == "pow" else DIRECT_NATIVE
    if not path.is_file() or binary is None or not binary.is_file():
        return None
    config = {key: settings[key] for key in H2_OPTIONS if key in settings}
    config.update(config_path=str(path), protocol="masque", masque_transport="h2")
    peer = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    return binary, peer, config


class SniProbeJob:
    def __init__(self):
        self.stopped = threading.Event()
        self._lock = threading.Lock()
        self._process = None

    def stop(self):
        self.stopped.set()
        with self._lock:
            process = self._process
            if process is not None and process.poll() is None:
                process.terminate()

    def run(self, engine, coordinator, names, on_route, on_result):
        route = resolve_probe_route(engine, coordinator)
        if self.stopped.is_set():
            return "stopped"
        if route is None:
            return "no_route"
        binary, peer, config = route
        with self._lock:
            if self.stopped.is_set():
                return "stopped"
            process = subprocess.Popen(
                [str(binary), "--sni-probe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self._process = process
        on_route(peer, json.dumps(config, sort_keys=True))
        try:
            with process.stdin as stdin:
                stdin.write(json.dumps({"config": config, "peer": peer, "names": names}))
            with process.stdout as stdout:
                for line in stdout:
                    if self.stopped.is_set():
                        return "stopped"
                    result = json.loads(line)
                    on_result(result)
            failed = process.wait() != 0
            return "stopped" if self.stopped.is_set() else "failed" if failed else "complete"
        finally:
            with self._lock:
                if process.poll() is None:
                    process.terminate()
                self._process = None
            process.wait()
