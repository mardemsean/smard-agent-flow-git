import subprocess
from polyapp.application.use_case import checkout_order
from polyapp.domain.service import Order


def persist_order(raw_id: str, cents: int) -> str:
    order: Order = checkout_order(raw_id, cents)
    proc = subprocess.run(["cmd", "/c", "echo", order.order_id], capture_output=True, text=True, shell=False, check=False)
    return f"saved:{order.order_id}:{order.cents}:{proc.returncode}"
