use poly_domain::Order;

pub fn approve_order(order: &Order) -> Result<u64, &'static str> {
    if order.is_valid() {
        Ok(order.id)
    } else {
        Err("invalid_order")
    }
}
