"""GeoIP lookup behind the threat map."""

import asyncio

from microsoc.plugins import geoip


def test_private_ips_get_stable_demo_locations():
    """Private and documentation IPs get a demo location that stays the same between calls."""
    a = asyncio.run(geoip.locate(["203.0.113.66", "10.0.0.5"]))
    b = asyncio.run(geoip.locate(["203.0.113.66"]))
    assert a["203.0.113.66"] == b["203.0.113.66"] and a["203.0.113.66"]["demo"] is True
    assert -90 <= a["10.0.0.5"]["lat"] <= 90 and -180 <= a["10.0.0.5"]["lon"] <= 180
    assert not geoip.is_public("192.168.1.1") and geoip.is_public("8.8.8.8")


def test_maxmind_is_used_before_ip_api(monkeypatch):
    """If the local database knows the IP, nothing is sent to ip-api.com."""
    place = {"city": "London", "country": "United Kingdom", "lat": 51.5, "lon": -0.1, "demo": False}
    monkeypatch.setattr(geoip, "_cache", {})
    monkeypatch.setattr(geoip, "maxmind_location", lambda ip: place)

    def no_network(*args, **kwargs):
        raise AssertionError("ip-api.com must not be called")
    monkeypatch.setattr(geoip.httpx, "AsyncClient", no_network)
    assert asyncio.run(geoip.locate(["81.2.69.142"])) == {"81.2.69.142": place}


def test_missing_or_broken_geolite_database_is_ignored(monkeypatch, tmp_path):
    """A missing or damaged database file means no answer, not a crash."""
    monkeypatch.setenv("MICROSOC_GEOLITE_DB", str(tmp_path / "none.mmdb"))
    assert geoip.maxmind_location("8.8.8.8") is None
    (tmp_path / "bad.mmdb").write_text("not a database")
    monkeypatch.setenv("MICROSOC_GEOLITE_DB", str(tmp_path / "bad.mmdb"))
    assert geoip.maxmind_location("8.8.8.8") is None
