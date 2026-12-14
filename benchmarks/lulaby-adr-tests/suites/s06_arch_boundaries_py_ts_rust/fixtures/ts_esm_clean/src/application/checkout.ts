import { type Order, validateOrder } from "@domain/order.js";

export function approveOrder(order: Order): string {
  if (!validateOrder(order)) {
    throw new Error("Invalid order");
  }
  return `approved:${order.id}`;
}
