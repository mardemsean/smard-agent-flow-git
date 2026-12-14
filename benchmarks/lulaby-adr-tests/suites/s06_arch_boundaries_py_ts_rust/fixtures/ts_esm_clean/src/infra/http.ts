import { approveOrder } from "@app/checkout.js";
import type { Order } from "@domain/order.js";

export function postOrderHttp(id: string, totalCents: number): string {
  const payload: Order = { id, totalCents };
  return approveOrder(payload);
}
