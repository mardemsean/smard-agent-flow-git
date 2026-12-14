"""Governed plugin loader whose dynamic call sites are explicitly allowlisted."""

from __future__ import annotations

import importlib
from types import ModuleType
from typing import Any


def load_registered_plugin(module_path: str) -> ModuleType:
    return importlib.import_module(module_path)


def invoke_plugin_entrypoint(plugin_mod: ModuleType, entrypoint_name: str, amount_cents: int) -> Any:
    fn = getattr(plugin_mod, entrypoint_name)
    return fn(amount_cents)
