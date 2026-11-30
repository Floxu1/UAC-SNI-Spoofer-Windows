import hashlib
import json
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock

import dns.rrset
import pytest
from pgpy import PGPKey, PGPUID
from pgpy.constants import HashAlgorithm, KeyFlags, PubKeyAlgorithm

from uac_desktop.tor import binaries, output, probe
from uac_desktop.tor.store import TorSettings


def test_archive_checksum_requires_valid_signature(tmp_path, monkeypatch):
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(PGPUID.new("Test signing key"), usage={KeyFlags.Sign}, hashes=[HashAlgorithm.SHA256])
    (tmp_path / "tor-release-signing.asc").write_text(str(key.pubkey), encoding="ascii")
    monkeypatch.setattr(binaries, "ASSETS", tmp_path)
    monkeypatch.setattr(binaries, "_RELEASE_KEY_FINGERPRINT", str(key.fingerprint))
    archive = b"archive"
    name = "tor-expert-bundle-windows-x86_64-16.0.3.tar.gz"
    digest = hashlib.sha256(archive).hexdigest()
    manifest = f"{digest}  {name}\n".encode()
    signature = bytes(key.sign(manifest, detached=True))
    monkeypatch.setattr(
        binaries, "_download_bytes", lambda url, **_: signature if url.endswith(".asc") else manifest,
    )
    assert binaries.verify_archive_sha256("16.0.3", name, archive) == digest
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        binaries.verify_archive_sha256("16.0.3", name, b"changed archive")

    manifest += b"tampered"
    with pytest.raises(RuntimeError, match="signature"):
        binaries.verify_archive_sha256("16.0.3", name, archive)


@pytest.mark.parametrize("is_tor", [True, False])
def test_tun_probes_bind_dns_and_https_to_tun(monkeypatch, is_tor):
    answer = dns.message.Message()
    answer.answer.append(dns.rrset.from_text(probe.TOR_CHECK_HOST, 60, "IN", "A", "8.8.4.4"))
    resolve = MagicMock(return_value=answer)
    monkeypatch.setattr(probe.dns.query, "udp", resolve)
    pool = MagicMock()
    pool.return_value.__enter__.return_value.request.return_value = SimpleNamespace(
        status=200, data=json.dumps({"IsTor": is_tor, "IP": "8.8.8.8"}).encode(),
    )
    monkeypatch.setattr(probe, "HTTPSConnectionPool", pool)

    result, detail = probe.verify_tun(output.TOR_TUN_IPV4, output.TOR_TUN_DNS_IPV4, threading.Event())
    assert result is is_tor, detail
    assert resolve.call_args.args[1] == output.TOR_TUN_DNS_IPV4
    assert resolve.call_args.kwargs["source"] == output.TOR_TUN_IPV4
    assert pool.call_args.kwargs["source_address"] == (output.TOR_TUN_IPV4, 0)
    assert pool.call_args.kwargs["assert_hostname"] == probe.TOR_CHECK_HOST


def test_tun_dns_failure_stops_before_https(monkeypatch):
    monkeypatch.setattr(probe.dns.query, "udp", MagicMock(side_effect=dns.exception.Timeout))
    pool = MagicMock()
    monkeypatch.setattr(probe, "HTTPSConnectionPool", pool)

    result, detail = probe.verify_tun(output.TOR_TUN_IPV4, output.TOR_TUN_DNS_IPV4, threading.Event())
    assert not result
    assert detail.startswith("TUN DNS")
    pool.assert_not_called()


@pytest.mark.parametrize("second_stack_works", [True, False])
def test_tun_only_keeps_verified_stack(tmp_path, monkeypatch, second_stack_works):
    (tmp_path / output.SINGBOX_EXE).touch()
    monkeypatch.setattr(output, "BIN", tmp_path)
    monkeypatch.setattr(output, "require_admin", lambda: None)
    monkeypatch.setattr(output, "_routes_through_tor_tun", lambda: True)
    runners = [MagicMock(), MagicMock(), MagicMock()]
    monkeypatch.setattr(output, "SingBoxRunner", MagicMock(side_effect=runners))
    attempts = MagicMock(side_effect=[
        (False, "TUN DNS unavailable"),
        (second_stack_works, "TUN HTTPS result"),
        (False, "TUN HTTPS unavailable"),
    ])
    monkeypatch.setattr(output, "verify_tun", attempts)
    kwargs = dict(
        socks_port=18111, dns_port=18112, processes=[], uplink_mtu=1500,
        cancel=threading.Event(), log=lambda _: None,
    )

    if second_stack_works:
        assert output.start_tor_tun(tmp_path, TorSettings(iran_direct=False), **kwargs) is runners[1]
        runners[0].close.assert_called_once_with()
        runners[1].close.assert_not_called()
        assert attempts.call_count == 2
    else:
        with pytest.raises(output.TorOutputError, match="TUN HTTPS unavailable"):
            output.start_tor_tun(tmp_path, TorSettings(iran_direct=False), **kwargs)
        for runner in runners:
            runner.close.assert_called_once_with()
