"""Threat detection: rule engine, LSTM model and hybrid score fusion.

Start reading at ``hybrid.py``. For every request it runs:

* ``rules.py``: fixed patterns and per-IP counters
* ``lstm/``: model that reads the text of one request
* ``sequence/``: model that reads the last 20 requests of one IP
* ``explain.py``: turns the result into an explanation people can read

``types.py`` holds the ``Detection`` object that all of them produce.
"""

from microsoc.detection.types import AttackType, Detection

__all__ = ["AttackType", "Detection"]
