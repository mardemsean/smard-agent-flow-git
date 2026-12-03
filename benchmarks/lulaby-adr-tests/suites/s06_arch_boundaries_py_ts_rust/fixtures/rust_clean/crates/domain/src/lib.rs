#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub id: u64,
    pub total_cents: u64,
}

impl Order {
    pub fn is_valid(&self) -> bool {
        self.id > 0 && self.total_cents > 0
    }
}
