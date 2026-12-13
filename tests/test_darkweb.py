import importlib

import httpx
import pytest
from fastapi.testclient import TestClient

from app import darkweb

BREACH = ("🚨🇹🇭 Alleged data breach of Example Bank (examplebank.co.th): 1.2M customer records offered on a forum. "
          "Threat actor: ShadowFox #DarkWeb #Thailand")
RANSOM = "LockBit ransomware group claims an attack on Acme Corp 🇺🇸 #Ransomware"
ACCESS = "Initial access to a Vietnamese telecom provider is being sold (RDP, domain admin)"


def test_parse_fields():
    p = darkweb.parse(BREACH)
    assert p["category"] == "data_breach" and p["countries"] == ["TH"] and p["actor"] == "ShadowFox"
    assert p["domains"] == ["examplebank.co.th"] and "darkweb" in p["hashtags"]
    r = darkweb.parse(RANSOM)
    assert r["category"] == "ransomware" and r["countries"] == ["US"] and r["actor"] == "LockBit"
    assert darkweb.parse("Database of a Thai retailer leaked, posted by threat actor @Kr4ken")["actor"] == "Kr4ken"
    assert darkweb.parse("A group claims a breach")["actor"] == ""
    v = darkweb.parse("🏴‍☠️ Akira has just published a new victim: Example Logistics 🇹🇭")
    assert v["category"] == "ransomware" and v["actor"] == "Akira" and v["countries"] == ["TH"]
    a = darkweb.parse(ACCESS)
    assert a["category"] == "access_sale" and a["countries"] == ["VN"]
    assert darkweb.parse("hello world")["category"] == "other" and darkweb.parse("")["countries"] == []


def test_watch_terms_and_match():
    terms = darkweb.watch_terms({"domain": "www.examplebank.co.th", "legal_name": "บริษัท ตัวอย่างแบงก์ จำกัด (มหาชน)",
                                 "display_name": "Example Bank Public Company Limited"}, ["ExPay", "ab"])
    assert terms[:3] == ["examplebank.co.th", "examplebank", "example bank"] and "ตัวอย่างแบงก์" in terms
    assert "expay" in terms and "ab" not in terms  # too short to be a safe term
    post = darkweb.from_tweet({"id": "10", "text": BREACH, "created_at": "2026-12-01T03:00:00.000Z"}, "DailyDarkWeb")
    assert darkweb.match(post, terms) == "examplebank.co.th"
    assert post["url"] == "https://x.com/DailyDarkWeb/status/10" and post["ts"] == 1796094000.0
    assert darkweb.match({"text": "examplebanking app leaked"}, ["examplebank"]) is None  # whole words only


@pytest.fixture
def x_api(monkeypatch):
    monkeypatch.setenv("X_BEARER_TOKEN", "tkn")
    darkweb.reset()
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        assert req.headers["authorization"] == "Bearer tkn"
        if req.url.path == "/2/users/by/username/DailyDarkWeb":
            return httpx.Response(200, json={"data": {"id": "777", "username": "DailyDarkWeb"}})
        if req.url.path == "/2/users/777/tweets":
            return httpx.Response(200, json={"data": [
                {"id": "12", "text": RANSOM, "created_at": "2026-12-02T00:00:00Z"},
                {"id": "11", "text": "short", "note_tweet": {"text": BREACH}, "created_at": "2026-12-01T00:00:00Z",
                 "entities": {"urls": [{"url": "https://t.co/x", "expanded_url": "https://dailydarkweb.net/example-bank"}]}}]})
        return httpx.Response(404)

    monkeypatch.setattr(darkweb, "http_client", lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                                                               headers=kw.get("headers")))
    yield calls
    darkweb.reset()


@pytest.mark.anyio
async def test_fetch_uses_x_api_v2(x_api):
    posts = await darkweb.fetch("DailyDarkWeb", None)
    assert [p["id"] for p in posts] == ["11", "12"]  # oldest first
    assert posts[0]["text"] == BREACH  # long-form text preferred over the truncated one
    assert posts[0]["links"] == ["https://dailydarkweb.net/example-bank"]
    q = dict(x_api[-1].url.params)
    assert q["exclude"] == "replies,retweets" and "since_id" not in q
    await darkweb.fetch("DailyDarkWeb", "12")
    assert dict(x_api[-1].url.params)["since_id"] == "12"
    assert sum(1 for c in x_api if "by/username" in c.url.path) == 1  # user id cached


@pytest.mark.anyio
async def test_fetch_errors(monkeypatch):
    monkeypatch.setenv("X_BEARER_TOKEN", "bad")
    darkweb.reset()
    monkeypatch.setattr(darkweb, "http_client", lambda **kw: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(401)), headers=kw.get("headers")))
    with pytest.raises(darkweb.XError) as e:
        await darkweb.fetch("DailyDarkWeb", None)
    assert e.value.code == "unauthorized"


def _app(tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("OSINT_API_KEY", "secret")
    monkeypatch.setenv("SOC_AUTOSTART", "off")
    import app.config, app.audit, app.soc_store, app.rbac, app.main
    for m in (app.config, app.audit, app.soc_store, app.rbac, app.main):
        importlib.reload(m)
    return app.main


def test_api_flow_alerts_and_permissions(tmp_path, monkeypatch):
    main = _app(tmp_path, monkeypatch)
    H = {"X-API-Key": "secret"}
    darkweb.reset()
    monkeypatch.delenv("X_BEARER_TOKEN", raising=False)
    posts = [darkweb.from_tweet({"id": "21", "text": BREACH, "created_at": "2026-12-01T00:00:00Z"}, "DailyDarkWeb"),
             darkweb.from_tweet({"id": "22", "text": "Hacktivists claim DDoS on a Thailand ministry website",
                                 "created_at": "2026-12-01T01:00:00Z"}, "DailyDarkWeb"),
             darkweb.from_tweet({"id": "23", "text": RANSOM, "created_at": "2026-12-01T02:00:00Z"}, "DailyDarkWeb")]
    seen = []

    async def fake_fetch(account, since_id):
        seen.append(since_id)
        return [p for p in posts if since_id is None or int(p["id"]) > int(since_id)]

    monkeypatch.setattr(darkweb, "fetch", fake_fetch)
    with TestClient(main.app) as c:
        d = c.get("/api/soc/darkweb", headers=H).json()
        assert d["status"]["configured"] is False and d["posts"] == []
        assert c.post("/api/soc/darkweb/refresh", headers=H).status_code == 409
        main.soc_store.set_setting("profile", {"domain": "examplebank.co.th", "legal_name": "Example Bank"}, "default")
        monkeypatch.setenv("X_BEARER_TOKEN", "tkn")
        r = c.post("/api/soc/darkweb/refresh", headers=H).json()
        assert r["new"] == 3 and r["error"] is None and seen == [None]
        evs = [e for e in main.hub.engine.events if (e.get("rule") or "").startswith("DWM")]
        assert sorted(e["rule"] for e in evs) == ["DWM-001", "DWM-002"]
        hit = next(e for e in evs if e["rule"] == "DWM-001")
        assert hit["severity"] == "high" and hit["watch_term"] == "examplebank.co.th" and not hit["simulated"]
        assert hit["indicator"] == "https://x.com/DailyDarkWeb/status/21" and hit.get("incident_id")
        assert c.post("/api/soc/darkweb/refresh", headers=H).status_code == 429  # once a minute
        d = c.get("/api/soc/darkweb", headers=H, params={"days": 365}).json()
        assert d["stats"]["total"] == 3 and d["stats"]["matched"] == 1 and d["stats"]["home"] == 2
        assert [p["id"] for p in d["posts"]] == ["23", "22", "21"]
        assert len(c.get("/api/soc/darkweb", headers=H, params={"days": 365, "matched": True}).json()["posts"]) == 2
        assert [p["id"] for p in c.get("/api/soc/darkweb", headers=H,
                                       params={"days": 365, "category": "ransomware"}).json()["posts"]] == ["23"]
        # a poll later only asks for posts after the newest stored one, and stores nothing twice
        darkweb._state["last_poll"] -= 120
        assert c.post("/api/soc/darkweb/refresh", headers=H).json()["new"] == 0 and seen[-1] == "23"
        # watchlist keywords
        w = c.put("/api/soc/darkweb/watch", headers=H, json={"keywords": ["Acme Corp", "x", "acme corp"]}).json()
        assert w["keywords"] == ["Acme Corp"] and "acme corp" in w["terms"]
        assert c.get("/api/soc/darkweb", headers=H, params={"days": 365}).json()["stats"]["matched"] == 2
        # viewers read, only curators poll or edit the watchlist
        v = c.post("/api/users", headers=H, json={"username": "vee", "role": "viewer"}).json()["token"]
        assert c.get("/api/soc/darkweb", headers={"X-API-Key": v}).status_code == 200
        assert c.post("/api/soc/darkweb/refresh", headers={"X-API-Key": v}).status_code == 403
        assert c.put("/api/soc/darkweb/watch", headers={"X-API-Key": v}, json={"keywords": []}).status_code == 403
        # the rules show in the catalog and the integration reports active
        cat = c.get("/api/soc/rules/catalog", headers=H).json()
        assert {"DWM-001", "DWM-002"} <= {r["id"] for r in cat["rules"]}
        integ = {i["id"]: i for i in c.get("/api/soc/integrations", headers=H).json()["integrations"]}
        assert integ["x_darkweb"]["status"] == "active"
    darkweb.reset()
