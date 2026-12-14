from rust_core import TelemetryPacket, encode_packet


def dispatch_telemetry(seq: int) -> int:
    pkt = TelemetryPacket(
        sequence_id=seq,
        latency_ms=12.5,
        service_slug="orders-api",
        retryable=True,
    )
    next_id: int = pkt.sequence_id + 1
    return encode_packet(pkt) + next_id
