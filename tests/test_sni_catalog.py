import json

from uac_desktop.direct.store import DirectSettings, DirectStore
from uac_desktop.pow.config import PowSettings, chain_outer_json
from uac_desktop.pow.store import PowStore
from uac_desktop.sni_catalog import BUILTIN_DOMAINS, RECOMMENDED_DOMAINS, manual_domains


def test_catalog_validation():
    assert len(set(RECOMMENDED_DOMAINS)) == len(RECOMMENDED_DOMAINS) == 33
    assert RECOMMENDED_DOMAINS[:4] == ("chatgpt.com", "www.chatgpt.com", "chat.openai.com", "ws.chatgpt.com")
    assert RECOMMENDED_DOMAINS[-1] == "moj.ir"
    assert BUILTIN_DOMAINS[:33] == RECOMMENDED_DOMAINS
    assert "cdn.materialdesignicons.com" in BUILTIN_DOMAINS
    assert manual_domains([
        " EXAMPLE.NET. ", "example.net", "chatgpt.com", "https://example.net",
        "example.net:443", "127.0.0.1", "::1", "abc..test", r"one\.example",
    ]) == ["example.net", "one.example"]


def test_engine_settings_and_pow_h2_payload(tmp_path):
    pow_store = PowStore(tmp_path / "pow")
    direct_store = DirectStore(tmp_path / "direct")
    assert pow_store.snapshot().masque_h2_sni == direct_store.settings().masque_h2_sni == "chatgpt.com"
    pow_store.save(PowSettings(masque_h2_sni="auto"))
    direct_store.save_settings(DirectSettings(masque_h2_sni="example.net"))
    pow_settings = PowStore(tmp_path / "pow").snapshot()
    assert pow_settings.masque_h2_sni == "auto"
    assert DirectStore(tmp_path / "direct").settings().masque_h2_sni == "example.net"
    for protocol, transport, expected in (
        ("masque", "h2", "auto"), ("masque", "h3", None), ("wireguard", "h2", None),
    ):
        payload = json.loads(chain_outer_json(tmp_path, protocol, pow_settings, masque_transport=transport))
        assert payload.get("pow_h2_sni") == expected
