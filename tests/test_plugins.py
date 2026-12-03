"""Plugin loading and live updates (microsoc/plugin_api.py)."""

import asyncio
import sys

from microsoc import plugin_api
from microsoc.api.pipeline import Broadcaster
from microsoc.detection.rules import RuleEngine
from microsoc.detection.types import AttackType
from microsoc.events import Event


def test_discover_loads_modules_and_skips_broken_ones(tmp_path, monkeypatch):
    """A good plugin is loaded and gets updates; broken and private modules are skipped."""
    pkg = tmp_path / "fakeplugins"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "good.py").write_text("seen = []\nasync def on_message(kind, data):\n    seen.append(kind)\n")
    (pkg / "broken.py").write_text("import does_not_exist_anywhere\n")
    (pkg / "_private.py").write_text("raise RuntimeError('must not be imported')\n")
    monkeypatch.syspath_prepend(str(tmp_path))

    mods = plugin_api.discover("fakeplugins")
    assert [m.__name__ for m in mods] == ["fakeplugins.good"]

    bus = Broadcaster()

    class Pipe:
        pass
    pipe = Pipe()
    pipe.bus = bus
    ctx = plugin_api.PluginContext(app=None, store=None, pipeline=pipe, detector=None, tools=None)
    asyncio.run(plugin_api.start(ctx, mods))
    asyncio.run(bus.send("incident", {"id": 1}))
    assert sys.modules["fakeplugins.good"].seen == ["incident"]


def test_plugins_can_add_signatures():
    """A plugin can add its own detection rule, as the honeypot does."""
    from datetime import datetime, timezone

    rules = RuleEngine()
    rules.add_signature("HP-TEST", AttackType.ABNORMAL, r"^/trap", 0.9, "trap path")
    ev = Event(datetime.now(timezone.utc), "198.51.100.1", "GET", "/trap")
    [det] = rules.inspect(ev)
    assert det.rule_ids == ["HP-TEST"]
