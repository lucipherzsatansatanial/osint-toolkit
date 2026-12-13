"""Dark Web Monitor: posts from public dark-web monitoring accounts on X (default @DailyDarkWeb) into the database.

How it works
- Reads the account timeline with the official X API v2 (bearer token in X_BEARER_TOKEN; no scraping).
  Accounts come from DARKWEB_X_ACCOUNTS (comma list, default DailyDarkWeb), polled every DARKWEB_POLL_MINUTES.
- Every post is stored once (global table: the posts are public) with fields parsed heuristically from the text:
  category (ransomware / data breach / access sale / ...), countries, threat actor, domains and hashtags.
  Parsing is best-effort: the original text and a link to the post are always kept.
- Each tenant's watchlist (workspace domain + organisation names + extra keywords) is matched against new posts:
  DWM-001 when the organisation is named, DWM-002 when the post concerns the home country (SOC_HOME_COUNTRY).

The posts are claims made by the monitoring account about what was seen on dark-web forums and leak sites.
They are not verified by this platform and nothing here visits the dark web.
"""
import os
import re
import time
from datetime import datetime

from app import config
from app.modules.common import http_client

API = "https://api.x.com/2"
RULES = {
    "DWM-001": ("Organisation named in a dark-web monitoring post", "high", "T1597", "Reconnaissance"),
    "DWM-002": ("Home-country organisation named in a dark-web monitoring post", "low", "T1597", "Reconnaissance"),
}
CATEGORIES = [  # first match wins; order = most specific first
    ("ransomware", r"ransomware|ransom group|new victim|leak site|encrypted|lockbit|akira|qilin|play\b|blackbasta|medusa|rhysida|8base|"
                   r"bianlian|cl0p|clop|ransomhub|hunters international|safepay|inc ransom|killsec|funksec"),
    ("access_sale", r"\baccess\b|initial access|\brdp\b|\bvpn\b|\bshell\b|webshell|admin panel|domain admin|citrix|fortinet"),
    ("credentials", r"credential|combolist|combo list|stealer|logs\b|login[s]?\b|password"),
    ("ddos", r"\bddos\b|denial of service"),
    ("defacement", r"defac"),
    ("data_breach", r"breach|leak|leaked|database|\bdb\b|dump|records|\bdata\b|exfiltrat|stolen"),
]
CATEGORY_TH = {"ransomware": "Ransomware", "access_sale": "ขายสิทธิ์เข้าถึง", "credentials": "Credentials รั่ว",
               "ddos": "DDoS", "defacement": "Defacement", "data_breach": "ข้อมูลรั่ว", "other": "อื่น ๆ"}
COUNTRIES = {  # name / demonym -> ISO 3166-1 alpha-2 (common in monitoring posts; extend as needed)
    "thailand": "TH", "thai": "TH", "vietnam": "VN", "indonesia": "ID", "malaysia": "MY", "singapore": "SG",
    "philippines": "PH", "cambodia": "KH", "laos": "LA", "myanmar": "MM", "india": "IN", "china": "CN", "japan": "JP",
    "korea": "KR", "taiwan": "TW", "hong kong": "HK", "australia": "AU", "united states": "US", "usa": "US",
    "u.s.": "US", "united kingdom": "GB", "uk": "GB", "germany": "DE", "france": "FR", "italy": "IT", "spain": "ES",
    "brazil": "BR", "mexico": "MX", "canada": "CA", "russia": "RU", "ukraine": "UA", "israel": "IL", "turkey": "TR",
    "saudi arabia": "SA", "uae": "AE", "united arab emirates": "AE", "egypt": "EG", "pakistan": "PK",
    "bangladesh": "BD", "argentina": "AR", "colombia": "CO", "peru": "PE", "chile": "CL", "poland": "PL",
    "netherlands": "NL", "belgium": "BE", "switzerland": "CH", "sweden": "SE", "south africa": "ZA", "nigeria": "NG",
    "vietnamese": "VN", "indonesian": "ID", "malaysian": "MY", "singaporean": "SG", "filipino": "PH", "cambodian": "KH",
    "indian": "IN", "chinese": "CN", "japanese": "JP", "korean": "KR", "taiwanese": "TW", "australian": "AU",
    "american": "US", "british": "GB", "german": "DE", "french": "FR", "italian": "IT", "spanish": "ES",
    "brazilian": "BR", "mexican": "MX", "canadian": "CA", "russian": "RU", "ukrainian": "UA", "israeli": "IL",
    "turkish": "TR", "saudi": "SA", "egyptian": "EG", "pakistani": "PK", "polish": "PL", "dutch": "NL",
}
_COUNTRY_RE = re.compile(r"(?<![a-z])(" + "|".join(sorted(map(re.escape, COUNTRIES), key=len, reverse=True)) + r")(?![a-z])")
_FLAG_RE = re.compile("([\U0001F1E6-\U0001F1FF]{2})")
_DOMAIN_RE = re.compile(r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))(?![\w-])", re.I)
_ACTOR_RE = re.compile(r"(?:threat actor|actor|group|attacker|seller)\s*[:\-–]\s*@?([A-Za-z0-9_.\-]{2,40})|"
                       r"(?:posted|claimed|listed|leaked|sold)\s+by\s+(?:threat actor\s+|the\s+)?@?([A-Za-z0-9_.\-]{2,40})", re.I)
_GANGS = re.compile(r"\b(lockbit|akira|qilin|blackbasta|black basta|medusa|rhysida|8base|bianlian|cl0p|clop|ransomhub|"
                    r"hunters international|safepay|inc ransom|killsec|funksec|play|everest|lynx|dragonforce|cicada3301)\b", re.I)
_NOT_ACTOR = {"the", "a", "an", "is", "has", "claims", "claim", "unknown", "threat", "group", "actor"}
_SKIP_DOMAINS = {"x.com", "t.co", "twitter.com", "dailydarkweb.net", "www.dailydarkweb.net"}
_LEGAL = re.compile(r"\b(co\.?,?\s*ltd\.?|company limited|limited|public company|plc|inc\.?|corp\.?|corporation|llc)\b|"
                    r"บริษัท|จำกัด|\(มหาชน\)|มหาชน", re.I)

_state = {"last_poll": None, "last_error": None, "last_new": 0, "user_ids": {}, "polling": False}


# ---------- configuration ----------
def token() -> str:
    return os.getenv("X_BEARER_TOKEN", "").strip()


def accounts() -> list[str]:
    raw = os.getenv("DARKWEB_X_ACCOUNTS", "DailyDarkWeb")
    return [a.strip().lstrip("@") for a in raw.split(",") if re.fullmatch(r"@?[A-Za-z0-9_]{1,15}", a.strip())][:5]


def poll_seconds() -> int:
    try:
        return max(15, int(os.getenv("DARKWEB_POLL_MINUTES", "60") or 60)) * 60
    except ValueError:
        return 3600


def enabled() -> bool:
    return bool(token())


def status() -> dict:
    return {"configured": enabled(), "accounts": accounts(), "poll_minutes": poll_seconds() // 60,
            "last_poll": _state["last_poll"], "last_error": _state["last_error"], "last_new": _state["last_new"],
            "source": "X API v2 (official)"}


def reset() -> None:
    _state.update(last_poll=None, last_error=None, last_new=0, user_ids={}, polling=False)


# ---------- parsing ----------
def _flag_to_iso(flag: str) -> str:
    return "".join(chr(ord(ch) - 0x1F1E6 + ord("A")) for ch in flag)


def parse(text: str) -> dict:
    """Best-effort fields from a monitoring post. Never invents a value: empty when not found."""
    low = (text or "").lower()
    category = next((c for c, rx in CATEGORIES if re.search(rx, low)), "other")
    countries = []
    for f in _FLAG_RE.findall(text or ""):
        iso = _flag_to_iso(f)
        if iso not in countries:
            countries.append(iso)
    for m in _COUNTRY_RE.findall(low):
        iso = COUNTRIES[m]
        if iso not in countries:
            countries.append(iso)
    domains = []
    for d in _DOMAIN_RE.findall(text or ""):
        d = d.lower().rstrip(".")
        if d not in _SKIP_DOMAINS and not d.endswith((".png", ".jpg", ".gif")) and d not in domains and "." in d:
            if not re.fullmatch(r"[\d.]+", d):
                domains.append(d)
    m = _ACTOR_RE.search(text or "")
    actor = (m.group(1) or m.group(2)).strip(".-") if m else ""
    if actor.lower() in _NOT_ACTOR:
        actor = ""
    if not actor and category == "ransomware":
        g = _GANGS.search(text or "")
        actor = g.group(1) if g else ""
    hashtags = sorted({h.lower() for h in re.findall(r"#(\w{2,40})", text or "")})
    return {"category": category, "countries": countries[:6], "domains": domains[:10], "actor": actor[:40],
            "hashtags": hashtags[:12]}


def _ts(created: str | None) -> float:
    try:
        return datetime.fromisoformat((created or "").replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


def from_tweet(t: dict, account: str) -> dict:
    text = ((t.get("note_tweet") or {}).get("text") or t.get("text") or "").strip()
    urls = [u.get("expanded_url") or u.get("url") for u in ((t.get("entities") or {}).get("urls") or [])]
    full = text + " " + " ".join(u for u in urls if u)
    post = {"id": str(t["id"]), "ts": _ts(t.get("created_at")), "account": account, "text": text[:4000],
            "url": f"https://x.com/{account}/status/{t['id']}", "links": [u for u in urls if u][:6], "source": "x"}
    post.update(parse(full))
    return post


# ---------- fetching (X API v2) ----------
class XError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


async def _get(client, path: str, params: dict | None = None) -> dict:
    r = await client.get(API + path, params=params)
    if r.status_code == 401:
        raise XError("unauthorized", "X API ปฏิเสธ token (401) — ตรวจ X_BEARER_TOKEN")
    if r.status_code == 403:
        raise XError("forbidden", "แพ็กเกจ X API นี้ไม่อนุญาตให้อ่าน timeline (403) — ตรวจระดับการใช้งานของ X API")
    if r.status_code == 429:
        raise XError("rate_limited", "เกินโควตา X API (429) — ระบบจะลองใหม่รอบถัดไป")
    if r.status_code >= 400:
        raise XError("http", f"X API ตอบ {r.status_code}")
    return r.json()


async def fetch(account: str, since_id: str | None) -> list[dict]:
    """New original posts (no replies / reposts) of one account, oldest first."""
    async with http_client(headers={"Authorization": f"Bearer {token()}"}) as c:
        uid = _state["user_ids"].get(account.lower())
        if not uid:
            data = await _get(c, f"/users/by/username/{account}")
            uid = (data.get("data") or {}).get("id")
            if not uid:
                raise XError("not_found", f"ไม่พบบัญชี @{account}")
            _state["user_ids"][account.lower()] = uid
        params = {"max_results": 100 if since_id else 50, "exclude": "replies,retweets",
                  "tweet.fields": "created_at,entities,note_tweet"}
        if since_id:
            params["since_id"] = since_id
        data = await _get(c, f"/users/{uid}/tweets", params)
    tweets = data.get("data") or []
    return sorted((from_tweet(t, account) for t in tweets if t.get("id")), key=lambda p: int(p["id"]))


# ---------- watchlist matching ----------
def watch_terms(profile: dict, keywords: list[str]) -> list[str]:
    """Organisation identifiers to look for: primary domain, its name label, organisation names, extra keywords."""
    terms = []
    dom = (profile.get("domain") or "").lower().strip().removeprefix("www.")
    if dom:
        terms.append(dom)
        label = dom.split(".")[0]
        if len(label) >= 4:
            terms.append(label)
    for k in ("display_name", "legal_name"):
        name = _LEGAL.sub(" ", profile.get(k) or "")
        name = re.sub(r"\s+", " ", name).strip(" ,.-").lower()
        if len(name) >= 4:
            terms.append(name)
    for k in keywords or []:
        k = re.sub(r"\s+", " ", str(k)).strip().lower()
        if len(k) >= 3:
            terms.append(k)
    out = []
    for t in terms:
        if t not in out:
            out.append(t)
    return out[:40]


def match(post: dict, terms: list[str]) -> str | None:
    hay = " ".join([post.get("text") or "", " ".join(post.get("domains") or []), " ".join(post.get("links") or [])]).lower()
    for t in terms:
        if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", hay):
            return t
    return None


def home_country() -> str:
    return config.settings.soc_home_country
