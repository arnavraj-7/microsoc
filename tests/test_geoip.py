"""GeoIP lookup behind the threat map."""

import asyncio

from microsoc.plugins import geoip


def test_private_ips_get_stable_demo_locations():
    a = asyncio.run(geoip.locate(["203.0.113.66", "10.0.0.5"]))
    b = asyncio.run(geoip.locate(["203.0.113.66"]))
    assert a["203.0.113.66"] == b["203.0.113.66"] and a["203.0.113.66"]["demo"] is True
    assert -90 <= a["10.0.0.5"]["lat"] <= 90 and -180 <= a["10.0.0.5"]["lon"] <= 180
    assert not geoip.is_public("192.168.1.1") and geoip.is_public("8.8.8.8")
