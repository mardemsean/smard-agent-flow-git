export interface Order {
  readonly id: string;
  readonly totalCents: number;
}

export function validateOrder(order: Order): boolean {
  return order.id.length > 0 && order.totalCents > 0;
}
