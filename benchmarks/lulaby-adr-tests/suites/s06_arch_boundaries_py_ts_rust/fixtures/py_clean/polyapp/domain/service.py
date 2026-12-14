from dataclasses import dataclass
from polyapp.shared.bridge import normalize_code


@dataclass(frozen=True)
class Order:
    order_id: str
    cents: int


def build_order(raw_id: str, cents: int) -> Order:
    if cents <= 0:
        raise ValueError("Order amount must be positive")
    return Order(order_id=normalize_code(raw_id), cents=cents)
