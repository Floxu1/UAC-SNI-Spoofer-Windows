"""UAC PoW engine configuration — Windows port of the mobile engine-3 config.

Mirrors ``PowCoreConfig`` + ``PowEngineSettings`` + the Psiphon strategy config
(``PowPsiphonProtocols.buildConfig``) from the Android app, so the Windows
engine dials exactly the same way: same recipes, same firewall plans, same
scan budgets, same Psiphon strategies.

Desktop differences (deliberate, documented):
- There is no SIM/carrier on Windows, so ``firewall=auto`` selects the
  Hamrah Aval (MCI) plan — the strict one. Same rule as mobile ("default must
  connect on Hamrah Aval").
- Ports avoid the Xray desktop pair (20808/20809): the aether outer leg
  listens on 1820 (same as mobile ``CHAIN_SOCKS_PORT``) and the Psiphon inner
  hop on 1821.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..sni_catalog import DEFAULT_H2_SNI, normalize_sni

# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------

#: Outer WARP/MASQUE leg (aether) SOCKS listen port. Same as mobile.
CHAIN_SOCKS_PORT = 1820
#: Psiphon inner-hop SOCKS listen port.
PSIPHON_SOCKS_PORT = 1821
#: Legacy/default aether listen port (unused in chain mode).
AETHER_SOCKS_PORT = 1819

# ---------------------------------------------------------------------------
# Modes / recipes / fetches (ids match mobile exactly)
# ---------------------------------------------------------------------------

OUTER_AUTO = "auto"
DISCOVERY_CACHE = "cache"
DISCOVERY_FRESH = "fresh"

SCAN_TURBO = "turbo"
SCAN_BALANCED = "balanced"
SCAN_THOROUGH = "thorough"
SCAN_MODES = (SCAN_TURBO, SCAN_BALANCED, SCAN_THOROUGH)

#: MASQUE first: MCI advanced filtering drops UDP before the handshake.
OUTER_LADDER = ["masque", "gool", "wireguard"]
MCI_LADDER = ["wireguard", "gool", "masque"]

FIREWALL_AUTO = "auto"
FIREWALL_IRANCELL = "irancell"
FIREWALL_MCI = "mci"
FIREWALLS = (FIREWALL_AUTO, FIREWALL_IRANCELL, FIREWALL_MCI)

RECIPE_AUTO = "auto"
RECIPE_WARP_V6 = "warp-v6"
RECIPE_WARP_ANY = "warp-any"
RECIPE_WOW_V6 = "wow-v6"
RECIPE_WOW_ANY = "wow-any"
RECIPE_MASQUE_H2 = "masque-h2"
RECIPE_MASQUE_H3 = "masque-h3"
RECIPE_MASQUE_H3_EXPERIMENTAL = "masque-h3-experimental"
RECIPE_MASQUE_H3_OVER_H2 = "masque-h3-over-h2"
EXPERIMENTAL_H3_RECIPES = (RECIPE_MASQUE_H3_EXPERIMENTAL, RECIPE_MASQUE_H3_OVER_H2)
EXIT_CHAIN, EXIT_WARP, EXIT_PSIPHON = "chain", "warp", "psiphon"
EXIT_MODES = (EXIT_CHAIN, EXIT_WARP, EXIT_PSIPHON)
H2_FINGERPRINTS = ("default", "chrome", "firefox", "safari", "android", "random")
MASQUE_IP_VERSIONS = ("auto", "v4", "v6", "both")
H2_OBFUSCATIONS = ("unchanged", "light", "off")
TUN_BACKENDS = ("stable", "gvisor")

RECIPE_MASQUE_H2_SPLIT = "masque-h2-split"
RECIPE_MASQUE_H2_SAVED = "masque-h2-saved"
RECIPES = (
    RECIPE_AUTO,
    RECIPE_WARP_V6,
    RECIPE_WARP_ANY,
    RECIPE_WOW_V6,
    RECIPE_WOW_ANY,
    RECIPE_MASQUE_H2,
    RECIPE_MASQUE_H3,
    *EXPERIMENTAL_H3_RECIPES,
    RECIPE_MASQUE_H2_SPLIT,
    RECIPE_MASQUE_H2_SAVED,
)

KEY_AUTO = "auto"
KEY_ECH = "ech"
KEY_FRAGMENT = "fragment"
KEY_EXTERNAL = "external"
#: Register / enroll through the WARP registration relay (a Cloudflare Worker).
#: The device only talks TLS to the relay host, so the filtered
#: api.cloudflareclient.com / cloudflare-ech.com names never leave it.
#: Started first, with no delay, in the auto race.
KEY_RELAY = "relay"
#: Register / enroll straight to api.cloudflareclient.com with TCP urgent-data
#: (OOB) desyncs of the ClientHello done natively in the core. Three methods
#: that got a real key on MCI are tried one after another (never in parallel):
#: disoob-byte0-ttl1, oob-insni+5-ttl1, oob-byte0-nottl; the first that the
#: API answers wins. No relay, no server, no admin. Auto runs this first and
#: only falls back to the relay race when all three fail.
KEY_OOB = "oob"
#: Retired ECH-DoH route: its outer SNI cloudflare-ech.com is filtered on MCI,
#: so it could never finish there. Saved settings with it migrate to auto.
KEY_DOH = "doh"
KEY_FETCHES = (KEY_AUTO, KEY_OOB, KEY_RELAY, KEY_ECH, KEY_FRAGMENT, KEY_EXTERNAL)
#: Old values that now mean auto.
KEY_FETCHES_RETIRED = (KEY_DOH, "ech-doh")
#: Modes that get the app-fetched ECHConfigList in AETHER_API_ECH. Empty since
#: the ECH-DoH route was retired (kept so older imports still resolve).
KEY_FETCHES_WITH_APP_ECH: tuple[str, ...] = ()
#: Built-in relay list, passed to the core as AETHER_API_RELAY. A file
#: ``relay_urls.json`` (JSON list of https URLs) in the app data dir overrides
#: it, so a remotely refreshed list can be dropped in without a new build.
RELAY_URLS_DEFAULT = ("https://dark-brook-3ef5.behroozuac5.workers.dev/",)
RELAY_URLS_FILENAME = "relay_urls.json"


def relay_urls(data_dir: Path | None = None) -> list[str]:
    """Relay URLs for the key route: ``relay_urls.json`` if valid, else built-in."""
    if data_dir is not None:
        try:
            raw = json.loads((Path(data_dir) / RELAY_URLS_FILENAME).read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                raw = raw.get("relays", [])
            urls = [str(u).strip() for u in raw if str(u).strip().lower().startswith("https://")]
            if urls:
                return urls
        except Exception:
            pass
    return list(RELAY_URLS_DEFAULT)

#: Mobile default: race ECH, split ClientHello and the current network; the
#: first TLS session that is ready claims the single register/enroll send.
DEFAULT_KEY_FETCH = KEY_AUTO
#: When the race (OOB first, then the relay after a short head start) fails,
#: one more try on the route that also works on Hamrah Aval:
#: the Cloudflare Worker relay (the ECH handshake never passes on MCI). This
#: also covers a network that was not ready yet right after Connect.
KEY_FETCH_FALLBACK = KEY_RELAY
#: ``aether --prepare-only`` (register + enroll). Mobile has no overall limit:
#: the native prepare runs until it finishes or is cancelled. Desktop mirrors
#: that: it keeps waiting while the core still reports progress, gives up after
#: KEY_FETCH_IDLE_TIMEOUT_S with no output at all, and never runs longer than
#: the KEY_FETCH_TIMEOUT_S safety cap. The core's own per-call timeouts are
#: 6s connect / 8s TLS / 15s exchange.
KEY_FETCH_TIMEOUT_S = 600
KEY_FETCH_RETRY_TIMEOUT_S = 600
KEY_FETCH_IDLE_TIMEOUT_S = 120

OBFUSCATION_PROFILES = ("off", "light", "balanced", "aggressive")

# ---------------------------------------------------------------------------
# Psiphon strategies (mirrors PowPsiphonProtocols)
# ---------------------------------------------------------------------------

FRONTED = [
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
]
DIRECT = [
    "TLS-OSSH",
    "OSSH",
    "SSH",
    "SHADOWSOCKS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "QUIC-OSSH",
    "CONJURE-OSSH",
]
FAST_DIRECT = ["TLS-OSSH", "OSSH", "SSH", "SHADOWSOCKS-OSSH"]
CHAINABLE = [
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "OSSH",
    "SSH",
]
ALTERNATE_DNS = ["208.67.222.222:5353", "9.9.9.9:9953", "208.67.220.220:5353"]
REGION_PHASE_TIMEOUT_SECONDS = 25
#: Automatic exit: a short first try in a nearby country, then any country.
NEARBY_PHASE_TIMEOUT_SECONDS = 12
#: Behind WARP the light protocols get a short first window before meek.
CHAINED_LIGHT_TIMEOUT_SECONDS = 20
#: How long the ladder waits for a strategy: that strategy's
#: EstablishTunnelTimeoutSeconds plus this margin (mobile ``watchLadder``:
#: +3 s for the nearby-country head start, +8 s for everything else).
PSIPHON_WAIT_MARGIN_S = 8
NEARBY_WAIT_MARGIN_S = 3
#: Head start for the last server that worked (Psiphon default is 1s).
SERVER_AFFINITY_GRACE_MS = 1_500
#: Countries close to Iran and to the usual WARP exits, nearest first.
NEARBY = [
    "DE", "NL", "AT", "PL", "CH", "SE", "FR", "GB", "CZ", "DK",
    "BE", "IT", "RS", "RO", "LT", "FI", "NO", "IE", "ES",
]

SERVER_ENTRY_SIGNATURE_PUBLIC_KEY = (
    "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="
)
REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY = (
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0R"
    "XYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCd"
    "ajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVs"
    "jiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVt"
    "cjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00"
    "Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eV"
    "ZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmI"
    "uTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1"
    "L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
)
EXCHANGE_OBFUSCATION_KEY = "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU="


@dataclass(frozen=True)
class PsiphonStrategy:
    name: str
    label: str
    timeout_seconds: int
    preferred_protocols: list[str]


STRATEGY_A = PsiphonStrategy(
    name="A", label="domain-fronted (CDN)", timeout_seconds=40,
    preferred_protocols=list(FRONTED),
)
STRATEGY_F = PsiphonStrategy(
    name="F", label="direct through WARP", timeout_seconds=28,
    preferred_protocols=list(FAST_DIRECT),
)
#: Ladder order matches mobile ``PowPsiphonProtocols.LADDER``.
STRATEGY_LADDER = (STRATEGY_A, STRATEGY_F)


def strategy_ladder(direct: bool) -> list[PsiphonStrategy]:
    """Strategy order for this leg (mirrors mobile ``PowPsiphonProtocols.ladder``).

    Direct Psiphon keeps the original order (fronted meek first). Behind WARP
    the light TLS-OSSH/OSSH/SSH/SS set goes first with a shorter timeout and
    fronted meek is the fallback.
    """
    if direct:
        return list(STRATEGY_LADDER)
    light = replace(STRATEGY_F, timeout_seconds=CHAINED_LIGHT_TIMEOUT_SECONDS)
    return [light, STRATEGY_A]


def strategy_signature(direct: bool | None = None) -> str:
    ladder = STRATEGY_LADDER if direct is None else strategy_ladder(direct)
    return ",".join(strategy.name for strategy in ladder)


def rtt_key(direct: bool, strategy_name: str) -> str:
    """RTTs are kept per leg: ``c`` behind WARP, ``d`` direct (same as mobile)."""
    return ("d" if direct else "c") + strategy_name


def start_index(
    ladder: list[PsiphonStrategy], remembered: int | None, rtt_by_name: dict[str, int]
) -> int:
    """First strategy to try: lowest saved RTT when two or more strategies were
    measured on this network, else the remembered winner, else the head."""
    measured = [i for i, s in enumerate(ladder) if int(rtt_by_name.get(s.name, 0) or 0) > 0]
    if len(measured) >= 2:
        return min(measured, key=lambda i: int(rtt_by_name[ladder[i].name]))
    if remembered is not None and 0 <= remembered < len(ladder):
        return remembered
    return 0


def auto_bias_region(
    remembered: str | None, available: list[str] | tuple[str, ...], remembered_only: bool = False
) -> str | None:
    """Country for the short head-start attempt when the exit is Automatic.

    A nearby country that worked on this network wins; otherwise the first
    nearby country Psiphon has advertised; otherwise Germany. None when
    Psiphon told us its regions and none of them is nearby.
    """
    live = {str(code).strip().upper() for code in available or () if len(str(code).strip()) == 2}

    def usable(code: str) -> bool:
        return not live or code in live

    last = (remembered or "").strip().upper()
    if last in NEARBY and usable(last):
        return last
    if remembered_only:
        return None
    for code in NEARBY:
        if usable(code):
            return code
    return None


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@dataclass
class PowSettings:
    exit_country_code: str = ""
    masque_h2_sni: str = DEFAULT_H2_SNI
    outer_transport: str = OUTER_AUTO
    obfuscation_profile: str = "balanced"
    h2_fragmentation: bool = True
    scan_mode: str = SCAN_BALANCED
    optimized_mode: bool = True
    firewall_profile: str = FIREWALL_AUTO
    link_recipe: str = RECIPE_AUTO
    chain_psiphon: bool = True
    exit_mode: str = ""
    key_fetch: str = DEFAULT_KEY_FETCH
    # Speed options (Settings > Speed). All off = the connect is unchanged.
    parallel_masque: bool = False
    irancell_h3: bool = False
    direct_psiphon_first: bool = False
    lowest_rtt_ip: bool = False
    # MASQUE/H2 tuning, same switches and defaults as mobile PowEngineSettings.
    quic_tuned: bool = False
    h2_large_windows: bool = True
    h2_socket_tuning: bool = True
    h2_speed_pick: bool = True
    h2_fragment_mode: str = "auto"
    h2_fingerprint: str = "default"
    masque_ip_version: str = "auto"
    h2_obfuscation: str = "unchanged"
    tun_mtu: int = 1400
    tun_backend: str = "stable"
    startup_speed_test: bool = False
    psiphon_tunnel_pool: bool = False
    routing_mode: str = "bypass"
    iran_direct: bool = True
    domains_direct: str = ""
    ips_direct: str = ""
    dns_sinkhole: bool = True
    webrtc_block: bool = True
    quic_block: bool = False
    ipv6_block: bool = True
    kill_switch: bool = False
    auto_connect: bool = False
    lan_share: bool = False
    lan_share_mode: str = "socks5"
    lan_share_port: int = 18080

    def validated(self) -> "PowSettings":
        from .regions import normalize_region

        country = normalize_region(self.exit_country_code)
        sni = self.masque_h2_sni.strip().lower()
        transport = (self.outer_transport or "").strip().lower() or OUTER_AUTO
        obfuscation = (self.obfuscation_profile or "").strip().lower() or "balanced"
        firewall = (self.firewall_profile or "").strip().lower()
        recipe = (self.link_recipe or "").strip().lower()
        fetch = (self.key_fetch or "").strip().lower()
        exit_mode = _choice(self.exit_mode, EXIT_MODES, EXIT_CHAIN if self.chain_psiphon else EXIT_WARP)
        return PowSettings(
            exit_country_code=country,
            masque_h2_sni="auto" if sni == "auto" else normalize_sni(sni) or DEFAULT_H2_SNI,
            outer_transport=transport if (transport == OUTER_AUTO or transport in OUTER_LADDER) else OUTER_AUTO,
            obfuscation_profile=obfuscation if obfuscation in OBFUSCATION_PROFILES else "balanced",
            h2_fragmentation=bool(self.h2_fragmentation),
            scan_mode=normalize_scan_mode(self.scan_mode),
            optimized_mode=bool(self.optimized_mode),
            firewall_profile=firewall if firewall in FIREWALLS else FIREWALL_AUTO,
            link_recipe=recipe if recipe in RECIPES else RECIPE_AUTO,
            chain_psiphon=exit_mode != EXIT_WARP,
            exit_mode=exit_mode,
            key_fetch=fetch if fetch in KEY_FETCHES else DEFAULT_KEY_FETCH,  # doh -> auto
            parallel_masque=bool(self.parallel_masque),
            irancell_h3=bool(self.irancell_h3),
            direct_psiphon_first=bool(self.direct_psiphon_first),
            lowest_rtt_ip=bool(self.lowest_rtt_ip),
            quic_tuned=bool(self.quic_tuned),
            h2_large_windows=bool(self.h2_large_windows),
            h2_socket_tuning=bool(self.h2_socket_tuning),
            h2_speed_pick=bool(self.h2_speed_pick),
            h2_fragment_mode=normalize_h2_fragment_mode(self.h2_fragment_mode),
            h2_fingerprint=_choice(self.h2_fingerprint, H2_FINGERPRINTS, "default"),
            masque_ip_version=_choice(self.masque_ip_version, MASQUE_IP_VERSIONS, "auto"),
            h2_obfuscation=_choice(self.h2_obfuscation, H2_OBFUSCATIONS, "unchanged"),
            tun_mtu=self.tun_mtu if type(self.tun_mtu) is int and 1000 <= self.tun_mtu <= 1500 else 1400,
            tun_backend=_choice(self.tun_backend, TUN_BACKENDS, "stable"),
            startup_speed_test=bool(self.startup_speed_test),
            psiphon_tunnel_pool=bool(self.psiphon_tunnel_pool),
            routing_mode=_choice(self.routing_mode, ("all", "bypass", "only"), "bypass"),
            iran_direct=bool(self.iran_direct),
            domains_direct=self.domains_direct if isinstance(self.domains_direct, str) else "",
            ips_direct=self.ips_direct if isinstance(self.ips_direct, str) else "",
            dns_sinkhole=bool(self.dns_sinkhole),
            webrtc_block=bool(self.webrtc_block),
            quic_block=bool(self.quic_block),
            ipv6_block=bool(self.ipv6_block),
            kill_switch=bool(self.kill_switch),
            auto_connect=bool(self.auto_connect),
            lan_share=bool(self.lan_share),
            lan_share_mode=_choice(self.lan_share_mode, ("socks5", "ps5"), "socks5"),
            lan_share_port=self.lan_share_port if type(self.lan_share_port) is int and 1 <= self.lan_share_port <= 65535 else 18080,
        )


def _choice(value: str, choices: tuple[str, ...], default: str) -> str:
    normalized = value.strip().lower() if isinstance(value, str) else ""
    return normalized if normalized in choices else default


DEFAULT_SETTINGS = PowSettings()

#: Class-level alias mirroring mobile ``PowEngineSettings.DEFAULT``.
PowSettings.DEFAULT = DEFAULT_SETTINGS  # type: ignore[attr-defined]


H2_FRAG_AUTO = "auto"
H2_FRAG_ON = "on"
H2_FRAG_OFF = "off"
H2_FRAG_CHOICES = (H2_FRAG_AUTO, H2_FRAG_ON, H2_FRAG_OFF)


def normalize_h2_fragment_mode(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    return value if value in H2_FRAG_CHOICES else H2_FRAG_AUTO


def normalize_scan_mode(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    if value in ("fast", SCAN_TURBO):
        return SCAN_TURBO
    if value in ("deep", SCAN_THOROUGH):
        return SCAN_THOROUGH
    if value == SCAN_BALANCED:
        return SCAN_BALANCED
    return SCAN_BALANCED


def uses_mci_firewall(settings: PowSettings) -> bool:
    if settings.firewall_profile == FIREWALL_MCI:
        return True
    if settings.firewall_profile == FIREWALL_IRANCELL:
        return False
    # No SIM on desktop: the strict (MCI) plan is the default.
    return True


@dataclass(frozen=True)
class OuterPlan:
    protocols: list[str]
    ip_mode: str
    masque_transport: str
    fragment: bool
    fixed_order: bool
    summary: str

    def ip_for(self, protocol: str) -> str:
        if self.ip_mode == "v6-warp":
            return "v6" if protocol in ("wireguard", "gool") else "v4"
        if self.ip_mode in ("v6", "v4", "both"):
            return self.ip_mode
        return "v4"


def outer_plan(settings: PowSettings, mci: bool) -> OuterPlan:
    recipe = settings.validated().link_recipe
    if recipe == RECIPE_WARP_V6:
        return OuterPlan(["wireguard"], "v6", "h3", False, True, "WARP IPv6")
    if recipe == RECIPE_WARP_ANY:
        return OuterPlan(["wireguard"], "both", "h3", False, True, "WARP any IP")
    if recipe == RECIPE_WOW_V6:
        return OuterPlan(["gool"], "v6", "h3", False, True, "WARP-in-WARP IPv6")
    if recipe == RECIPE_WOW_ANY:
        return OuterPlan(["gool"], "both", "h3", False, True, "WARP-in-WARP any IP")
    if recipe == RECIPE_MASQUE_H2:
        return OuterPlan(["masque"], "both", "h2", False, True, "MASQUE HTTP/2")
    if recipe == RECIPE_MASQUE_H3:
        return OuterPlan(["masque"], "v4", "h3", False, True, "MASQUE HTTP/3")
    if recipe == RECIPE_MASQUE_H3_EXPERIMENTAL:
        return OuterPlan(["masque"], "v4", "h3-experimental", False, True, "MASQUE HTTP/3 experimental")
    if recipe == RECIPE_MASQUE_H3_OVER_H2:
        return OuterPlan(["masque"], "v4", "h3-over-h2", False, True, "MASQUE HTTP/3 over HTTP/2")
    if recipe == RECIPE_MASQUE_H2_SPLIT:
        return OuterPlan(["masque"], "v4", "h2", True, True, "MASQUE HTTP/2 split hello")
    if recipe == RECIPE_MASQUE_H2_SAVED:
        return OuterPlan(["masque"], "both", "h2", False, True, "MASQUE HTTP/2 saved IPs")
    if mci:
        # Same dial that connected on an MCI modem: HTTP/2, full ClientHello,
        # v4 and v6.
        return OuterPlan(["masque"], "both", "h2", False, True, "MASQUE HTTP/2")
    return OuterPlan(list(OUTER_LADDER), "v4", "h3", False, False, "Irancell ladder")


def candidates(settings: PowSettings, mci: bool = False) -> list[str]:
    mode = settings.outer_transport
    ladder = MCI_LADDER if mci else OUTER_LADDER
    if not mode or mode == OUTER_AUTO:
        return list(ladder)
    if mode in ladder or mode in OUTER_LADDER:
        return [mode]
    return list(ladder)


def key_protocols(recipe: str) -> list[str]:
    if recipe in (RECIPE_WOW_V6, RECIPE_WOW_ANY):
        return ["wireguard", "gool"]
    if recipe in (RECIPE_MASQUE_H2, RECIPE_MASQUE_H3, RECIPE_MASQUE_H2_SPLIT,
                  RECIPE_MASQUE_H2_SAVED, *EXPERIMENTAL_H3_RECIPES):
        return ["masque"]
    if recipe in (RECIPE_WARP_V6, RECIPE_WARP_ANY):
        return ["wireguard"]
    return ["wireguard", "gool", "masque"]


def outer_label(protocol: str) -> str:
    return {"masque": "MASQUE", "wireguard": "WireGuard", "gool": "WoW"}.get(
        protocol, protocol.upper()
    )


def outer_budget_ms(protocol: str, retune: bool = False, scan_mode: str = SCAN_BALANCED) -> int:
    if retune:
        return {"masque": 14_000, "wireguard": 11_000}.get(protocol, 16_000)
    scan = normalize_scan_mode(scan_mode)
    if scan == SCAN_TURBO:
        masque, wireguard, gool = 90_000, 24_000, 34_000
    elif scan == SCAN_THOROUGH:
        masque, wireguard, gool = 180_000, 55_000, 70_000
    else:
        masque, wireguard, gool = 120_000, 36_000, 48_000
    return {"masque": masque, "wireguard": wireguard}.get(protocol, gool)


def attempt_scan_mode(protocol: str, offset: int, scan_mode: str, retune: bool = False) -> str:
    """Scan depth for one outer attempt (mobile ``PowConnectionCoordinator``:
    the first MASQUE attempt of a fresh connect always runs the thorough scan,
    which also gets the 180 s budget; later attempts use the user's scan mode)."""
    if not retune and offset == 0 and protocol == "masque":
        return SCAN_THOROUGH
    return normalize_scan_mode(scan_mode)


# ---------------------------------------------------------------------------
# JSON builders (mirror chainOuterJson / keyRequestJson / certRenewJson)
# ---------------------------------------------------------------------------


def identity_path(data_dir: Path) -> Path:
    return Path(data_dir) / "uac-pow.toml"


def masque_cache_path(data_dir: Path) -> Path:
    return Path(data_dir) / "uac-pow-masque-cache.json"


def lastconn_path(data_dir: Path) -> Path:
    return Path(data_dir) / "uac-pow-lastconn.toml"


def clean_h2_path(data_dir: Path) -> Path:
    return Path(data_dir) / "uac-pow-clean-h2.json"


def adaptive_path(data_dir: Path) -> Path:
    return Path(data_dir) / "uac-pow-adaptive.json"


# ---------------------------------------------------------------------------
# Adaptive H2 fragmentation (mirrors PowAdaptiveObfuscation + h2FragmentEffective)
# ---------------------------------------------------------------------------

#: Same thresholds as mobile PowQualityPolicy / PowAdaptiveObfuscation.
JITTER_THRESHOLD_MS = 120
ADAPTIVE_FAILS_TO_ENABLE = 2
ADAPTIVE_STABLE_OFF_MS = 3 * 60_000
#: Desktop probe cadence (mobile idle interval) and settle time.
ADAPTIVE_PROBE_INTERVAL_S = 25
ADAPTIVE_SETTLE_S = 10


def is_jitter_high(samples_ms) -> bool:
    clean = [int(s) for s in samples_ms or () if int(s or 0) > 0]
    if len(clean) < 2:
        return False
    low, high = min(clean), max(clean)
    return (high - low) >= JITTER_THRESHOLD_MS and high >= (low * 13 // 10)


def adaptive_on(data_dir: Path) -> bool:
    """Read at the next outer (re)connect; never forces a reconnect by itself."""
    try:
        return bool(json.loads(adaptive_path(data_dir).read_text(encoding="utf-8")).get("on", False))
    except Exception:
        return False


class AdaptiveObfuscation:
    """Turns H2 fragmentation on only when DPI is likely (RTT jitter + failures).

    Kept in its own file so it never overwrites the user's H2 fragment choice
    (mobile keeps it in a separate pref key for the same reason).
    """

    def __init__(self, data_dir: Path, log=None) -> None:
        self._data_dir = Path(data_dir)
        self._log = log or (lambda _message: None)
        self.dpi_fails = 0

    def adaptive_on(self) -> bool:
        return adaptive_on(self._data_dir)

    def _set(self, on: bool) -> None:
        path = adaptive_path(self._data_dir)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"on": bool(on)}), encoding="utf-8")
        except OSError:
            pass

    def reset(self) -> None:
        """The user turned the HTTP/2 fragment switch off: back to plain auto."""
        self.dpi_fails = 0
        self._set(False)

    def on_probe(self, success: bool, jitter_high: bool) -> None:
        if not success or jitter_high:
            self.dpi_fails += 1
        else:
            self.dpi_fails = max(0, self.dpi_fails - 1)

    def should_enable(self, settings: "PowSettings", rtt_variance_high: bool) -> bool:
        if normalize_h2_fragment_mode(settings.h2_fragment_mode) != H2_FRAG_AUTO:
            return False
        if self.adaptive_on():
            return True
        if rtt_variance_high and self.dpi_fails >= ADAPTIVE_FAILS_TO_ENABLE:
            self._log(f"Adaptive H2 fragmentation ON (DPI suspected jitter+fails={self.dpi_fails})")
            self._set(True)
            return True
        return False

    def should_disable(self, settings: "PowSettings", stable_ms: int) -> bool:
        if stable_ms <= 0:
            return False
        if normalize_h2_fragment_mode(settings.h2_fragment_mode) != H2_FRAG_AUTO:
            return False
        if not self.adaptive_on():
            return False
        if stable_ms > ADAPTIVE_STABLE_OFF_MS and self.dpi_fails == 0:
            self._log("Adaptive H2 fragmentation OFF (stable)")
            self._set(False)
            return True
        return False


def h2_fragment_effective(
    settings: "PowSettings",
    protocol: str,
    plan: "OuterPlan",
    adaptive: bool = False,
    masque_transport: str | None = None,
) -> bool:
    """H2 fragment: On/Off are the user's; Auto = recipe default OR the adaptive
    DPI flag. MASQUE over HTTP/2 only (mobile ``h2FragmentEffective``)."""
    transport = masque_transport or plan.masque_transport
    if not (protocol == "masque" and transport == "h2"):
        return False
    mode = normalize_h2_fragment_mode(getattr(settings, "h2_fragment_mode", H2_FRAG_AUTO))
    if mode == H2_FRAG_ON:
        return True
    if mode == H2_FRAG_OFF:
        return False
    return bool(plan.fragment or adaptive)


def chain_outer_json(
    data_dir: Path,
    protocol: str,
    settings: PowSettings,
    discovery: str = DISCOVERY_CACHE,
    scan_mode: str = SCAN_BALANCED,
    mci: bool = False,
    masque_transport: str | None = None,
    adaptive: bool | None = None,
) -> str:
    settings = settings.validated()
    plan = outer_plan(settings, mci)
    transport = (masque_transport or plan.masque_transport) if protocol == "masque" else "h3"
    strict_ip = protocol == "masque" and settings.masque_ip_version != "auto"
    h2_obfuscation = protocol == "masque" and transport == "h2" and settings.h2_obfuscation != "unchanged"
    if adaptive is None:
        adaptive = adaptive_on(data_dir)
    payload = {
        "config_path": str(identity_path(data_dir)),
        "protocol": protocol,
        "listen": f"127.0.0.1:{CHAIN_SOCKS_PORT}",
        "scan_mode": normalize_scan_mode(scan_mode),
        "ip_scan": settings.masque_ip_version if strict_ip else plan.ip_for(protocol),
        "ip_scan_strict": strict_ip,
        "endpoint_cache_path": str(masque_cache_path(data_dir)),
        "endpoint_discovery": "clean" if settings.link_recipe == RECIPE_MASQUE_H2_SAVED else discovery,
        "masque_transport": transport,
        "obfuscation_profile": settings.h2_obfuscation if h2_obfuscation else settings.obfuscation_profile,
        "retry_obfuscation_profiles": True,
        "tls_curve_preset": "chrome",
        "wireguard_data_check": True,
        "log_level": "info",
        "perf_profile": "high",
        "h2_fragmentation": h2_fragment_effective(settings, protocol, plan, bool(adaptive), transport),
        "quic_tuned": settings.quic_tuned,
        "h2_large_windows": settings.h2_large_windows,
        "h2_socket_tuning": settings.h2_socket_tuning,
        "h2_speed_pick": settings.h2_speed_pick,
        "h2_fingerprint": settings.h2_fingerprint,
        "api_camo": settings.key_fetch,
        "api_relay": ",".join(relay_urls(data_dir)),
        "gateway": False,
    }
    if protocol == "masque" and transport == "h2":
        payload["pow_h2_sni"] = settings.masque_h2_sni
    return json.dumps(payload)


def key_request_json(data_dir: Path, settings: PowSettings, protocol: str) -> str:
    payload = json.loads(
        chain_outer_json(data_dir, protocol, settings, mci=uses_mci_firewall(settings))
    )
    payload["protocol"] = protocol
    # Mobile parity (PowCoreConfig.keyRequestJson): the user's key-fetch
    # setting, "auto" by default = the ECH / split-hello / direct race.
    payload["api_camo"] = settings.validated().key_fetch
    return json.dumps(payload)


def cert_renew_json(data_dir: Path, settings: PowSettings) -> str:
    payload = json.loads(key_request_json(data_dir, settings, "masque"))
    payload["renew_masque"] = True
    return json.dumps(payload)


# ---------------------------------------------------------------------------
# Psiphon config builder (mirrors PowPsiphonProtocols.buildConfig)
# ---------------------------------------------------------------------------


def psiphon_config(
    socks_port: int,
    data_directory: str,
    preferred_region: str | None,
    strategy: PsiphonStrategy,
    optimized_mode: bool = True,
    direct: bool = False,
    server_entries_path: str = "",
    region_bias: bool = False,
    upstream_port: int = CHAIN_SOCKS_PORT,
    iran_direct: bool = True,
) -> str:
    from .regions import egress_region as _egress_region

    config: dict = {
        "PropagationChannelId": "FFFFFFFFFFFFFFFF",
        "SponsorId": "1111111111111111",
        "EgressRegion": "",
        "EstablishTunnelTimeoutSeconds": strategy.timeout_seconds,
        "DataDirectory": data_directory,
        "ClientVersion": "1",
        "TunnelProtocol": "",
        "RemoteServerListURL": "",
        "LocalSocksProxyPort": socks_port,
        "RemoteServerListSignaturePublicKey": REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY,
        "ServerEntrySignaturePublicKey": SERVER_ENTRY_SIGNATURE_PUBLIC_KEY,
        "ExchangeObfuscationKey": EXCHANGE_OBFUSCATION_KEY,
        "EmitBytesTransferred": True,
        "DeviceRegion": "IR",
        "ConnectionWorkerPoolSize": 12 if optimized_mode else 16,
        "EmitDiagnosticNotices": True,
        "DNSResolverPreferredAlternateServers": list(ALTERNATE_DNS),
        "DNSResolverPreferAlternateServerProbability": 1.0 if optimized_mode else 0.35,
        "DNSResolverAttemptsPerPreferredServer": 2 if optimized_mode else 1,
        "InproxyEnabled": False,
        "InproxyAllowClient": False,
        "EstablishTunnelServerAffinityGracePeriodMilliseconds": SERVER_AFFINITY_GRACE_MS,
    }
    if not direct:
        config["UpstreamProxyURL"] = f"socks5://127.0.0.1:{upstream_port}"
    if strategy.name == "A":
        config["InitialLimitTunnelProtocols"] = list(FRONTED)
        config["InitialLimitTunnelProtocolsCandidateCount"] = 24
        config["LimitTunnelProtocols"] = list(FRONTED)
        config["ConnectionWorkerPoolSize"] = 12
        config["NetworkLatencyMultiplier"] = 1.5
        config["MeekTransformedHostName"] = "cdnjs.cloudflare.com"
        config["MeekSNIServerName"] = "cdnjs.cloudflare.com"
    else:
        config["LimitTunnelProtocols"] = list(FAST_DIRECT)
        config["InitialLimitTunnelProtocols"] = list(FAST_DIRECT)
        config["InitialLimitTunnelProtocolsCandidateCount"] = 16
        config["ConnectionWorkerPoolSize"] = 6
        config["NetworkLatencyMultiplier"] = 1.0
    config["EstablishTunnelTimeoutSeconds"] = strategy.timeout_seconds
    if preferred_region:
        region = _egress_region(preferred_region)
        if region:
            config["EgressRegion"] = region
            if region_bias:
                # Nearby-country head start for Automatic: keep the
                # strategy's protocol preference, give it a short window.
                config["EstablishTunnelTimeoutSeconds"] = NEARBY_PHASE_TIMEOUT_SECONDS
            else:
                config["EstablishTunnelTimeoutSeconds"] = REGION_PHASE_TIMEOUT_SECONDS
    if direct:
        meek_only = all(p.startswith("FRONTED-") for p in strategy.preferred_protocols)
        if meek_only:
            protocols = ["FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH"]
        else:
            protocols = ["TLS-OSSH", "SHADOWSOCKS-OSSH"]
        config["LimitTunnelProtocols"] = protocols
        config["InitialLimitTunnelProtocols"] = protocols
        config["InitialLimitTunnelProtocolsCandidateCount"] = 16 if meek_only else 8
        config["EstablishTunnelTimeoutSeconds"] = 90 if meek_only else 35
        config["ConnectionWorkerPoolSize"] = 8 if meek_only else 6
        config["DNSResolverPreferAlternateServerProbability"] = 0
        if iran_direct:
            config["SplitTunnelRegions"] = ["IR"]
        config.pop("DNSResolverPreferredAlternateServers", None)
        if meek_only:
            config["MeekTransformedHostName"] = "cdnjs.cloudflare.com"
            config["MeekSNIServerName"] = "cdnjs.cloudflare.com"
    preference = config.get("InitialLimitTunnelProtocols")
    if preference is not None:
        chainable = [p for p in preference if p in CHAINABLE]
        if not chainable:
            config.pop("InitialLimitTunnelProtocols", None)
            config.pop("InitialLimitTunnelProtocolsCandidateCount", None)
        else:
            config["InitialLimitTunnelProtocols"] = chainable
    # NOTE: server entries travel as the helper's -serverList file flag, not
    # inside this JSON. Unknown keys must not reach LoadConfig.
    _ = server_entries_path
    return json.dumps(config)


def psiphon_wait_seconds(config_json: str, fallback_seconds: int, region_bias: bool = False) -> int:
    """Ladder wait for one strategy: the EstablishTunnelTimeoutSeconds that this
    strategy's config really carries, plus the mobile margin (+3 s nearby head
    start, +8 s otherwise; PowConnectionCoordinator.watchLadder)."""
    try:
        establish = int(json.loads(config_json).get("EstablishTunnelTimeoutSeconds") or 0)
    except (TypeError, ValueError):
        establish = 0
    if establish <= 0:
        establish = int(fallback_seconds)
    return establish + (NEARBY_WAIT_MARGIN_S if region_bias else PSIPHON_WAIT_MARGIN_S)


# ---------------------------------------------------------------------------
# Last-connect description (mirrors PowLastConnect.describe)
# ---------------------------------------------------------------------------


@dataclass
class LastConnect:
    protocol: str = ""
    transport: str = ""
    ip: str = ""
    peer: str = ""
    through_psiphon: bool = True

    def describe(self) -> str:
        if not self.protocol:
            return ""
        if self.protocol == "psiphon":
            return "Psiphon"
        name = {"wireguard": "WireGuard", "gool": "WARP-in-WARP", "masque": "MASQUE"}.get(
            self.protocol, self.protocol
        )
        transport_label = {"h2": "HTTP/2", "h3": "HTTP/3"}.get(self.transport, "")
        host = self.peer.split("%")[0].split("]")[0]
        if self.ip == "v6" or self.peer.startswith("[") or host.count(":") > 1:
            ip_label = "IPv6"
        elif self.ip == "v4" or host.count(".") == 3:
            ip_label = "IPv4"
        else:
            ip_label = ""
        head = " · ".join(
            part for part in (name, transport_label, ip_label, self.peer) if part
        )
        return head + (" · Psiphon" if self.through_psiphon else " · WARP")


# ---------------------------------------------------------------------------
# UI choice lists (Fa/En labels mirror the mobile panel)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Choice:
    id: str
    fa: str
    en: str


FIREWALL_CHOICES = (
    Choice(FIREWALL_AUTO, "خودکار", "Automatic"),
    Choice(FIREWALL_IRANCELL, "ایرانسل", "Irancell"),
    Choice(FIREWALL_MCI, "همراه اول", "Hamrah Aval"),
)
RECIPE_CHOICES = (
    Choice(RECIPE_AUTO, "خودکار", "Automatic"),
    Choice(RECIPE_WARP_V6, "WireGuard · IPv6", "WireGuard · IPv6"),
    Choice(RECIPE_WARP_ANY, "WireGuard · IPv4 + IPv6", "WireGuard · IPv4 + IPv6"),
    Choice(RECIPE_WOW_V6, "WARP-in-WARP · IPv6", "WARP-in-WARP · IPv6"),
    Choice(RECIPE_WOW_ANY, "WARP-in-WARP · IPv4 + IPv6", "WARP-in-WARP · IPv4 + IPv6"),
    Choice(RECIPE_MASQUE_H2, "MASQUE · HTTP/2", "MASQUE · HTTP/2"),
    Choice(RECIPE_MASQUE_H2_SAVED, "MASQUE · HTTP/2 · saved", "MASQUE · HTTP/2 · saved"),
    Choice(RECIPE_MASQUE_H3, "MASQUE · HTTP/3", "MASQUE · HTTP/3"),
    Choice(RECIPE_MASQUE_H2_SPLIT, "MASQUE · HTTP/2 · split", "MASQUE · HTTP/2 · split"),
)
SCAN_CHOICES = (
    Choice(SCAN_TURBO, "سریع", "Fast"),
    Choice(SCAN_BALANCED, "بالانس", "Balanced"),
    Choice(SCAN_THOROUGH, "عمیق", "Deep"),
)
EXIT_CHOICES = (
    Choice("chain", "وارپ، بعد سایفون", "WARP, then Psiphon"),
    Choice("warp", "فقط وارپ", "WARP only"),
)
FETCH_CHOICES = (
    Choice(KEY_AUTO, "خودکار (مسابقه)", "Automatic (race)"),
    Choice(KEY_OOB, "OOB", "OOB (disoob)"),
    Choice(KEY_RELAY, "رله", "Relay"),
    Choice(KEY_ECH, "ECH", "ECH"),
    Choice(KEY_FRAGMENT, "قطع سلام", "Split hello"),
    Choice(KEY_EXTERNAL, "شبکه فعلی", "Current network"),
)

RECIPE_HINTS_FA = {
    RECIPE_WARP_V6: "WireGuard فقط IPv6. اگر IPv6 نباشد زود رد می‌شود.",
    RECIPE_WARP_ANY: "WireGuard روی IPv4 و IPv6.",
    RECIPE_WOW_V6: "WARP-in-WARP فقط IPv6.",
    RECIPE_WOW_ANY: "WARP-in-WARP روی IPv4 و IPv6.",
    RECIPE_MASQUE_H2: "اول آی‌پی‌های تمیز ذخیره‌شده، بعد اسکن HTTP/2. آی‌پی جدید به لیست اضافه می‌شود.",
    RECIPE_MASQUE_H2_SAVED: "فقط آی‌پی‌های تمیز ذخیره‌شده. اسکن نمی‌شود.",
    RECIPE_MASQUE_H3: "MASQUE HTTP/3 روی IPv4.",
    RECIPE_MASQUE_H2_SPLIT: "MASQUE HTTP/2 با سلام قطع‌شده.",
    RECIPE_AUTO: "ایرانسل: MASQUE HTTP/3 بعد WARP. همراه اول: MASQUE HTTP/2، اول آی‌پی تمیز.",
}


# ---------------------------------------------------------------------------
# Speed options (all off by default)
# ---------------------------------------------------------------------------

#: Irancell HTTP/3: short H3 window before the HTTP/2 fallback.
IRANCELL_H3_BUDGET_MS = 25_000
#: Direct Psiphon fast mode: one short direct try before WARP.
DIRECT_FAST_BUDGET_S = 15
#: Parallel MASQUE: extra sessions get this long to come up.
PARALLEL_EXTRA_BUDGET_MS = 25_000
#: Parallel MASQUE on a network with one known address: the extra session's own scan.
PARALLEL_DISCOVERY_BUDGET_MS = 120_000
