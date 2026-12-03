"""Plugin API: optional features live in ``microsoc/plugins/`` as separate modules.

A plugin module may define any of:

* ``router``  – a FastAPI ``APIRouter``; mounted under ``/api``
* ``async def setup(ctx: PluginContext)`` – called once at startup (start background tasks here)
* ``async def on_message(kind: str, data)`` – receives every live update the dashboard gets
* ``async def shutdown(ctx: PluginContext)`` – called on shutdown

Plugins are discovered automatically, so adding a feature never requires editing the core
app. A plugin whose optional dependency is missing is skipped with a warning.

``microsoc/api/app.py`` calls ``discover()`` at import (to mount the routers), ``start()`` at
startup and ``stop()`` at shutdown.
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
    """The core objects a plugin may use in setup() and shutdown()."""
    app: Any
    store: Any
    pipeline: Any
    detector: Any
    tools: Any
    tasks: list = field(default_factory=list)  # background tasks a plugin started; stop() cancels them


def discover(package: str = "microsoc.plugins") -> list[ModuleType]:
    """Import every module in the package, in name order, and return the ones that loaded."""
    pkg = importlib.import_module(package)
    found = []
    for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda i: i.name):
        if info.name.startswith("_"):  # a name starting with _ is not loaded as a plugin
            continue
        try:
            found.append(importlib.import_module(f"{package}.{info.name}"))
        except ImportError as exc:
            # An optional package is missing: skip this plugin, keep the rest.
            log.warning("plugin %s skipped: %s", info.name, exc)
    return found


async def _maybe_await(value):
    """Let setup() and shutdown() be plain or async functions."""
    if inspect.isawaitable(value):
        await value


async def start(ctx: PluginContext, plugins: list[ModuleType]) -> None:
    """Subscribe each plugin to live updates and run its setup()."""
    for mod in plugins:
        if hasattr(mod, "on_message"):
            ctx.pipeline.bus.subscribe(mod.on_message)
        if hasattr(mod, "setup"):
            try:
                await _maybe_await(mod.setup(ctx))
            except Exception:
                # One broken plugin must not stop the backend from starting.
                log.exception("plugin %s failed to start", mod.__name__)


async def stop(ctx: PluginContext, plugins: list[ModuleType]) -> None:
    """Cancel the plugins' background tasks and run each shutdown()."""
    for task in ctx.tasks:
        task.cancel()
    for mod in plugins:
        if hasattr(mod, "shutdown"):
            try:
                await _maybe_await(mod.shutdown(ctx))
            except Exception:
                log.exception("plugin %s failed to stop", mod.__name__)


# Helpers for plugin routes: the core objects live on app.state (set in app.py's lifespan), so a
# route can reach them from its Request without importing the app.
def store(request: Request):
    return request.app.state.store


def pipeline(request: Request):
    return request.app.state.pipeline


def tools(request: Request):
    return request.app.state.tools
