"""Baseline pytest test exercising allowlisted dynamic plugin dispatch."""

from __future__ import annotations

import os

from app.plugin_loader import invoke_plugin_entrypoint, load_registered_plugin


def test_allowlisted_tax_plugin() -> None:
    target = os.environ.get("SMARD_TARGET_PLUGIN", "app.plugins.tax_br")
    mod = load_registered_plugin(target)
    assert invoke_plugin_entrypoint(mod, "compute_tax", 1000) == 120
