import json

import pytest

from test_pow_engine import _coordinator
from uac_desktop.pow.config import PowSettings
from uac_desktop.pow.coordinator import PowEngineError
from uac_desktop.pow.personal_psiphon import build_personal_config, parse_personal_config
from uac_desktop.pow.store import PowStore


ENTRY = b'legacy port secret cert {"ipAddress":"192.0.2.1"}'.hex()


def test_personal_target_and_protocol_are_used_with_app_owned_listener(tmp_path):
    imported = parse_personal_config(json.dumps({
        "PropagationChannelId": "1234567890ABCDEF",
        "SponsorId": "FEDCBA0987654321",
        "TargetServerEntry": ENTRY,
        "LimitTunnelProtocols": ["OSSH"],
        "LocalSocksProxyPort": 10444,
        "LocalHttpProxyPort": 10445,
        "ListenInterface": "any",
        "DataRootDirectory": "untrusted",
    }))
    config = json.loads(build_personal_config(imported, tmp_path, 20808))
    assert config["TargetServerEntry"] == ENTRY
    assert config["LimitTunnelProtocols"] == ["OSSH"]
    assert config["LocalSocksProxyPort"] == 20808
    assert config["DisableLocalHTTPProxy"] is True
    assert "ListenInterface" not in config
    assert "DataRootDirectory" not in config

    store = PowStore(tmp_path)
    store.select_personal_psiphon(True, imported)
    restarted = PowStore(tmp_path)
    assert restarted.personal_psiphon() == imported
    assert "TargetServerEntry" not in json.dumps(restarted.saved_settings())
    restarted.select_personal_psiphon(False)
    assert not restarted.personal_psiphon()
    restarted.select_personal_psiphon(True)
    assert restarted.personal_psiphon() == imported


@pytest.mark.parametrize("text", ["[]", "{}", "bad json"])
def test_invalid_personal_config_is_rejected(text):
    with pytest.raises(ValueError):
        parse_personal_config(text)


@pytest.mark.parametrize("connects", [True, False])
def test_personal_exit_uses_only_imported_server(tmp_path, monkeypatch, connects):
    coordinator, store, _, aether, psiphon = _coordinator(
        tmp_path, monkeypatch, ready=set(), psiphon_succeed_on=int(not connects),
    )
    store.select_personal_psiphon(True, {
        "PropagationChannelId": "1234567890ABCDEF",
        "SponsorId": "FEDCBA0987654321",
        "TargetServerEntry": ENTRY,
    })
    start = psiphon.start

    def start_personal(config, path, *, bundled_entries):
        assert not bundled_entries
        assert json.loads(config)["TargetServerEntry"] == ENTRY
        start(config, path)

    monkeypatch.setattr(psiphon, "start", start_personal)
    monkeypatch.setattr(coordinator, "_enable_proxy", lambda: None)
    try:
        settings = PowSettings(exit_mode="warp")
        if connects:
            coordinator.connect(settings, proxy_mode=True)
        else:
            with pytest.raises(PowEngineError, match="Personal Psiphon configuration could not connect"):
                coordinator.connect(settings, proxy_mode=True)
        assert psiphon.attempts == 1
        assert not aether.started
    finally:
        coordinator.disconnect()
