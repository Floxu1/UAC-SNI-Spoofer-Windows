"""Import a personal ConsoleClient configuration targeting one Psiphon server."""

import ipaddress
import json
import re
from pathlib import Path


MAX_CONFIG_BYTES = 256 * 1024


def parse_personal_config(text: str) -> dict:
    if len(text) > MAX_CONFIG_BYTES:
        raise ValueError("Psiphon configuration is too large")
    config = json.loads(text.lstrip("\ufeff"))
    if not isinstance(config, dict):
        raise ValueError("Expected a Psiphon JSON object")
    for key in ("PropagationChannelId", "SponsorId"):
        value = config.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{16}", value):
            raise ValueError(f"Invalid {key}")
    entry = config.get("TargetServerEntry")
    if not isinstance(entry, str) or not re.fullmatch(r"(?:[a-fA-F0-9]{2})+", entry):
        raise ValueError("Invalid TargetServerEntry")
    try:
        _, _, _, _, fields = bytes.fromhex(entry).split(b" ", 4)
        address = json.loads(fields)["ipAddress"]
        if not isinstance(address, str):
            raise ValueError("Invalid server address")
        ipaddress.ip_address(address)
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("Invalid TargetServerEntry") from exc
    imported = {key: config[key] for key in ("PropagationChannelId", "SponsorId", "TargetServerEntry")}
    if "LimitTunnelProtocols" in config:
        protocols = config["LimitTunnelProtocols"]
        if not isinstance(protocols, list) or not all(
            isinstance(protocol, str) and re.fullmatch(r"[A-Z0-9-]{1,64}", protocol)
            for protocol in protocols
        ):
            raise ValueError("Invalid LimitTunnelProtocols")
        imported["LimitTunnelProtocols"] = protocols
    return imported


def build_personal_config(imported: dict, data_dir: Path, socks_port: int, *, iran_direct: bool = False) -> str:
    config = {
        **imported,
        "DataDirectory": str(data_dir),
        "LocalSocksProxyPort": socks_port,
        "DisableLocalHTTPProxy": True,
        "DisableRemoteServerListFetcher": True,
        "EstablishTunnelTimeoutSeconds": 35,
        "EmitBytesTransferred": True,
    }
    if iran_direct:
        config["SplitTunnelRegions"] = ["IR"]
    return json.dumps(config)
