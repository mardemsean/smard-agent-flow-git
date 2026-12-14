#[repr(C)]
#[derive(Clone, Debug, PartialEq)]
pub struct TelemetryPacket {
    pub sequence_id: u32,
    pub latency_ms: f64,
    pub service_slug: String,
    pub retryable: bool,
}

pub fn encode_packet(packet: TelemetryPacket) -> u32 {
    packet.sequence_id.saturating_add(1)
}
