"""Plugin API: optional features live in ``microsoc/plugins/`` as separate modules.

A plugin module may define any of:

* ``router``  – a FastAPI ``APIRouter``; mounted under ``/api``
* ``async def setup(ctx: PluginContext)`` – called once at startup (start background tasks here)
* ``async def on_message(kind: str, data)`` – receives every live update the dashboard gets
* ``async def shutdown(ctx: PluginContext)`` – called on shutdown

Plugins are discovered automatically, so adding a feature never requires editing the core
app. A plugin whose optional dependency is missing is skipped with a warning.
"""

from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

from fastapi import Request

log = logging.getLogger(__name__)


@dataclass
class PluginContext:
    app: Any
    store: Any
    pipeline: Any
    detector: Any
    tools: Any
    tasks: list = field(default_factory=list)


def discover(package: str = "microsoc.plugins") -> list[ModuleType]:
    pkg = importlib.import_module(package)
    found = []
    for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        try:
            found.append(importlib.import_module(f"{package}.{info.name}"))
        except ImportError as exc:
            log.warning("plugin %s skipped: %s", info.name, exc)
    return found


async def _maybe_await(value):
    if inspect.isawaitable(value):
        await value


async def start(ctx: PluginContext, plugins: list[ModuleType]) -> None:
    for mod in plugins:
        if hasattr(mod, "on_message"):
            ctx.pipeline.bus.subscribe(mod.on_message)
        if hasattr(mod, "setup"):
            try:
                await _maybe_await(mod.setup(ctx))
            except Exception:
                log.exception("plugin %s failed to start", mod.__name__)


async def stop(ctx: PluginContext, plugins: list[ModuleType]) -> None:
    for task in ctx.tasks:
        task.cancel()
    for mod in plugins:
        if hasattr(mod, "shutdown"):
            try:
                await _maybe_await(mod.shutdown(ctx))
            except Exception:
                log.exception("plugin %s failed to stop", mod.__name__)


# Helpers for plugin routes: the core objects live on app.state.
def store(request: Request):
    return request.app.state.store


def pipeline(request: Request):
    return request.app.state.pipeline


def tools(request: Request):
    return request.app.state.tools
