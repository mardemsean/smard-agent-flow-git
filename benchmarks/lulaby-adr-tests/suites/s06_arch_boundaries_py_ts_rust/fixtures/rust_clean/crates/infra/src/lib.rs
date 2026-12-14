use poly_application::approve_order;
use poly_domain::Order;

pub fn handle_http_post(id: u64, total_cents: u64) -> Result<u64, &'static str> {
    let order = Order { id, total_cents };
    approve_order(&order)
}
