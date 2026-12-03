from polyapp.domain.service import Order, build_order
from polyapp.shared.bridge import normalize_code


def checkout_order(raw_id: str, cents: int) -> Order:
    return build_order(normalize_code(raw_id), cents)
