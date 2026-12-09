"""Recommended Windows catalog and the previous Android 2.1.5 catalog."""

import re

DEFAULT_H2_SNI = "chatgpt.com"
RECOMMENDED_DOMAINS = (DEFAULT_H2_SNI, *"""
www.chatgpt.com
chat.openai.com
ws.chatgpt.com
android.chat.openai.com
tcr9i.chat.openai.com
chess.com
cloudflareinsights.com
grok.com
elsevier.com
qaraati.ir
iranva.ir
app.hubspot.com
masterwow.ir
ilovepdf.com
tgju.org
hcaptcha.com
github.com
sciencedirect.com
researchgate.net
hyundai.com
verizon.com
scopus.com
sourceforge.net
speedtest.net
npmjs.com
tandfonline.com
speedtest.org
yahoo.com
openai.com
uploadina.com
letsencrypt.org
moj.ir
""".split())

_PREVIOUS_DOMAINS = (DEFAULT_H2_SNI, *"""
openlibrary.org
www.hcaptcha.com
dash.cloudflare.com
api.nuget.org
nuget.org
debian.org
archive.ubuntu.com
letsencrypt.org
digicert.com
playstation.com
cloudflare.com
vercel.com
nextjs.org
react.dev
vitejs.dev
npmjs.com
pypi.org
sourceforge.net
tandfonline.com
stackoverflow.com
sciencedirect.com
coingecko.cfd
cdnjs.cloudflare.com
ajax.cloudflare.com
workers.dev
pages.dev
api.cloudflare.com
www.cloudflare.com
blog.cloudflare.com
images.unsplash.com
cdn.jsdelivr.net
fonts.googleapis.com
fonts.gstatic.com
www.bootstrapcdn.com
unpkg.com
api.github.com
raw.githubusercontent.com
avatars.githubusercontent.com
www.reddit.com
static.reddit.com
cdn.sstatic.net
www.cloudflarestatus.com
developers.cloudflare.com
fastly.jsdelivr.net
esm.sh
cdn.skypack.dev
source.unsplash.com
images.pexels.com
static.pexels.com
use.fontawesome.com
kit.fontawesome.com
camo.githubusercontent.com
gist.githubusercontent.com
styles.redditmedia.com
www.redditstatic.com
stackexchange.com
superuser.com
developer.mozilla.org
mdn.mozilla.org
docs.gitlab.com
about.gitlab.com
status.cloudflare.com
stackpath.bootstrapcdn.com
www.npmjs.com
registry.npmjs.org
one.one.one.one
api.mixpanel.com
api.segment.io
api.amplitude.com
static.cloudflare.com
cdn.cloudflare.net
assets.cloudflare.com
api.intercom.io
community.cloudflare.com
support.cloudflare.com
radar.cloudflare.com
jspm.dev
cdn.materialdesignicons.com
""".split())


BUILTIN_DOMAINS = tuple(dict.fromkeys((*RECOMMENDED_DOMAINS, *_PREVIOUS_DOMAINS)))

def normalize_sni(value: str) -> str:
    name = value.strip().replace(r"\.", ".").removesuffix(".").lower()
    labels = name.split(".")
    if (len(name) <= 253 and len(labels) >= 2 and re.search(r"[a-z]", labels[-1])
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in labels)):
        return name
    return ""


def manual_domains(lines) -> list[str]:
    return list(dict.fromkeys(
        name for line in lines if (name := normalize_sni(line)) and name not in BUILTIN_DOMAINS
    ))
