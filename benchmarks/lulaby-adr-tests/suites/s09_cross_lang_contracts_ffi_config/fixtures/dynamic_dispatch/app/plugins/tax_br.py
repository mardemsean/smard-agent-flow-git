"""Allowlisted Brazilian tax calculation leaf plugin (intentionally zero internal imports)."""


def compute_tax(amount_cents: int) -> int:
    return (amount_cents * 12) // 100
