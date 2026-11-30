"""Tor Expert Bundle discovery & verified downloader for Dev, Portable, and MSI installs."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import re
import tarfile
import tempfile
import threading
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin

import requests
from pgpy import PGPKey, PGPSignature

from ..install_type import InstallType, current_installation, pe_architecture
from ..paths import ASSETS, BIN, DATA_DIR

LogFn = Callable[[str], None]

TOR_EXE = "tor.exe"
LYREBIRD_EXE = "lyrebird.exe"
OBFS4PROXY_EXE = "obfs4proxy.exe"
SNOWFLAKE_EXE = "snowflake-client.exe"
CONJURE_EXE = "conjure-client.exe"
PT_CONFIG_JSON = "pt_config.json"

_RELEASES_JSON = "https://aus1.torproject.org/torbrowser/update_3/release/downloads.json"
_DIST_INDEX = "https://dist.torproject.org/torbrowser/"
# https://support.torproject.org/tor-browser/getting-started/verifying-tor-browser/
_RELEASE_KEY_FINGERPRINT = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"
_MAX_ARCHIVE_BYTES = 80 * 1024 * 1024
_MAX_MEMBER_BYTES = 50 * 1024 * 1024
_BYPASS_METHODS = (
    "mutator_vec26_fastpath_oob",
    "mutator_vec24_rfc_4rec",
    "uac_disoob_byte0_ttl1",
    "mutator_vec01_oob_400",
)
_WANTED_FILES = {
    f"tor/{TOR_EXE}": TOR_EXE,
    f"tor/pluggable_transports/{LYREBIRD_EXE}": LYREBIRD_EXE,
    f"tor/pluggable_transports/{OBFS4PROXY_EXE}": OBFS4PROXY_EXE,
    f"tor/pluggable_transports/{SNOWFLAKE_EXE}": SNOWFLAKE_EXE,
    f"tor/pluggable_transports/{CONJURE_EXE}": CONJURE_EXE,
    f"tor/pluggable_transports/{PT_CONFIG_JSON}": PT_CONFIG_JSON,
    "data/geoip": "geoip",
    "data/geoip6": "geoip6",
}


def runtime_tor_bin_dir() -> Path:
    return Path(DATA_DIR) / "tor" / "bin"


def tor_binary_dirs() -> tuple[Path, ...]:
    """Search bundled directory (_internal/bin/tor or bin/tor) first, then APPDATA/tor/bin."""
    unique: list[Path] = []
    for folder in (BIN / "tor", runtime_tor_bin_dir(), BIN):
        if folder not in unique:
            unique.append(folder)
    return tuple(unique)


def _dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".uac_write_test"
        probe.write_bytes(b"ok")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def writable_tor_bin_dir() -> Path:
    """Use bin/tor for Development & writable Portable installs; use APPDATA/tor/bin for MSI."""
    if current_installation().kind != InstallType.MSI:
        bundled = BIN / "tor"
        if _dir_writable(bundled):
            return bundled
    target = runtime_tor_bin_dir()
    target.mkdir(parents=True, exist_ok=True)
    return target


def find_tor_asset(name: str) -> Path | None:
    for directory in tor_binary_dirs():
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def tor_binaries_ready() -> bool:
    has_pt = find_tor_asset(LYREBIRD_EXE) is not None or find_tor_asset(OBFS4PROXY_EXE) is not None
    return find_tor_asset(TOR_EXE) is not None and has_pt


def _download_direct(url: str, proxy: str, timeout: float) -> bytes:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    sess = requests.Session()
    sess.trust_env = False
    try:
        resp = sess.get(
            url,
            proxies=proxies,
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 UAC-Tor/1.0"},
            allow_redirects=True,
        )
        resp.raise_for_status()
        return resp.content
    finally:
        sess.close()


def _download_one_bypass_hop(url: str, timeout: float, cancel: threading.Event | None) -> tuple[str | None, bytes | None]:
    from .bridges import custom_https_request

    for method in _BYPASS_METHODS:
        if cancel is not None and cancel.is_set():
            raise RuntimeError("Tor binary download cancelled")
        try:
            code, hdrs, body = custom_https_request(
                url,
                method=method,
                timeout=max(timeout, 60.0),
                max_bytes=_MAX_ARCHIVE_BYTES,
            )
            if code in (301, 302, 303, 307, 308) and hdrs.get("location"):
                return urljoin(url, hdrs["location"]), None
            if 200 <= code < 300 and body:
                return None, body
        except Exception:
            continue
    raise RuntimeError(f"Could not download {url}")


def _download_bytes(
    url: str,
    *,
    proxy: str = "",
    timeout: float = 45.0,
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
) -> bytes:
    log = log or (lambda _m: None)
    try:
        return _download_direct(url, proxy, timeout)
    except Exception as exc:
        if proxy or (cancel is not None and cancel.is_set()):
            raise
        log(f"Tor core direct download failed ({type(exc).__name__}); retrying with DPI bypass")

    current = url
    for _ in range(5):
        next_url, body = _download_one_bypass_hop(current, timeout, cancel)
        if body is not None:
            return body
        if next_url is None:
            break
        current = next_url
    raise RuntimeError("Too many redirects while downloading Tor Expert Bundle")


def discover_expert_bundle_url(
    *,
    proxy: str = "",
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
) -> tuple[str, str, str]:
    """Return (version, archive_name, archive_url) for the latest Windows x86_64 Expert Bundle."""
    version = ""
    try:
        raw = _download_bytes(_RELEASES_JSON, proxy=proxy, timeout=20.0, cancel=cancel, log=log)
        version = str(json.loads(raw.decode("utf-8", errors="replace")).get("version") or "").strip()
    except Exception:
        version = ""
    if not version:
        html = _download_bytes(_DIST_INDEX, proxy=proxy, timeout=20.0, cancel=cancel, log=log).decode(
            "utf-8", errors="replace"
        )
        versions = re.findall(r'href="(\d+\.\d+(?:\.\d+)?)/"', html)
        if not versions:
            raise RuntimeError("Could not discover latest Tor Expert Bundle version")
        versions.sort(key=lambda v: tuple(int(p) for p in v.split(".")), reverse=True)
        version = versions[0]
    archive_name = f"tor-expert-bundle-windows-x86_64-{version}.tar.gz"
    return version, archive_name, f"{_DIST_INDEX}{version}/{archive_name}"


def _parse_sha256_manifest(manifest_text: str, archive_name: str) -> str:
    for raw_line in manifest_text.splitlines():
        parts = raw_line.strip().split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        filename = parts[-1].lstrip("*").removeprefix("./")
        if filename == archive_name and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            return digest
    return ""


def _verify_manifest_signature(manifest: bytes, signature_blob: bytes) -> None:
    key, _ = PGPKey.from_blob((ASSETS / "tor-release-signing.asc").read_bytes())
    signature = PGPSignature.from_blob(signature_blob)
    # Use the key shipped with the application, independent of the download server.
    signer = key.subkeys.get(signature.signer, key)
    if (
        key.fingerprint != _RELEASE_KEY_FINGERPRINT
        or key.is_expired
        or signer.is_expired
        or signature.is_expired
        or not key.verify(manifest, signature)
    ):
        raise RuntimeError("Tor checksum manifest has no valid Tor Project signature")


def verify_archive_sha256(
    version: str,
    archive_name: str,
    raw_archive: bytes,
    *,
    proxy: str = "",
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
) -> str:
    """Verify the Tor Project signature before trusting the archive checksum."""
    manifest_url = f"{_DIST_INDEX}{version}/sha256sums-signed-build.txt"
    manifest_bytes = _download_bytes(manifest_url, proxy=proxy, timeout=25.0, cancel=cancel, log=log)
    signature = _download_bytes(manifest_url + ".asc", proxy=proxy, timeout=25.0, cancel=cancel, log=log)
    _verify_manifest_signature(manifest_bytes, signature)
    expected = _parse_sha256_manifest(manifest_bytes.decode("utf-8", errors="replace"), archive_name)
    if not expected:
        raise RuntimeError(f"Checksum entry for {archive_name} was not found in sha256sums-signed-build.txt")
    actual = hashlib.sha256(raw_archive).hexdigest().lower()
    if not hmac.compare_digest(actual, expected):
        raise RuntimeError(f"Tor archive SHA-256 mismatch: expected {expected[:16]}..., got {actual[:16]}...")
    return actual


def _match_member_target(member: tarfile.TarInfo) -> str | None:
    if not member.isfile() or member.size < 0 or member.size > _MAX_MEMBER_BYTES:
        return None
    norm = member.name.replace("\\", "/").lstrip("./")
    if not norm or ".." in Path(norm).parts or norm.startswith("/"):
        return None
    for suffix, target in _WANTED_FILES.items():
        if norm == suffix or norm.endswith("/" + suffix):
            return target
    return None


def _extract_verified_members(raw_archive: bytes, stage: Path) -> list[str]:
    extracted: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:gz") as archive:
        for member in archive.getmembers():
            out_name = _match_member_target(member)
            if not out_name:
                continue
            stream = archive.extractfile(member)
            if stream is None:
                continue
            data = stream.read(_MAX_MEMBER_BYTES + 1)
            if len(data) > _MAX_MEMBER_BYTES:
                raise RuntimeError(f"Archive entry {out_name} exceeds maximum safe size")
            (stage / out_name).write_bytes(data)
            extracted.append(out_name)
    return extracted


def _validate_extracted_binaries(stage: Path) -> None:
    for required_exe in (TOR_EXE, LYREBIRD_EXE):
        exe_path = stage / required_exe
        if not exe_path.is_file():
            raise RuntimeError(f"Tor archive is missing required executable: {required_exe}")
        if pe_architecture(exe_path) != "x64":
            raise RuntimeError(f"Unexpected PE architecture for {required_exe} (expected x64)")


def install_tor_bundle(
    destination: Path | None = None,
    *,
    proxy: str = "",
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
) -> Path:
    """Download, SHA-256 verify, validate x64 PE binaries, and atomically install Tor Expert Bundle."""
    log = log or (lambda _m: None)
    dest = writable_tor_bin_dir() if destination is None else Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    version, archive_name, url = discover_expert_bundle_url(proxy=proxy, cancel=cancel, log=log)
    log(f"Tor core: downloading Tor Expert Bundle {version}")
    raw = _download_bytes(url, proxy=proxy, timeout=90.0, cancel=cancel, log=log)
    digest = verify_archive_sha256(version, archive_name, raw, proxy=proxy, cancel=cancel, log=log)
    log(f"Tor core: signature and SHA-256 verified ({digest[:16]}...)")

    with tempfile.TemporaryDirectory(prefix="tor-dl-", dir=dest) as stage_str:
        stage = Path(stage_str)
        extracted = _extract_verified_members(raw, stage)
        _validate_extracted_binaries(stage)
        for fname in extracted:
            (stage / fname).replace(dest / fname)

    log(f"Tor core: installed {version} into {dest} ({', '.join(sorted(extracted))})")
    return dest


def ensure_tor_binaries(
    *,
    proxy: str = "",
    cancel: threading.Event | None = None,
    log: LogFn | None = None,
) -> Path:
    if tor_binaries_ready():
        found = find_tor_asset(TOR_EXE)
        if found is not None:
            return found
    dest = install_tor_bundle(proxy=proxy, cancel=cancel, log=log)
    return dest / TOR_EXE


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download & verify Tor Expert Bundle (Windows x64)")
    parser.add_argument("--bundled", action="store_true", help="Install into project bin/tor for Portable/MSI builds")
    parser.add_argument("--proxy", default="", help="Optional HTTP/SOCKS proxy URL")
    parser.add_argument("--force", action="store_true", help="Re-download even if binaries already exist")
    args = parser.parse_args(argv)

    target = (BIN / "tor").resolve() if args.bundled else writable_tor_bin_dir()
    if not args.bundled and not args.force and tor_binaries_ready():
        print(f"[TOR] Found existing binaries at {find_tor_asset(TOR_EXE)}")
        return 0
    try:
        install_tor_bundle(target, proxy=args.proxy, log=print)
        return 0
    except Exception as exc:
        print(f"[TOR] Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
