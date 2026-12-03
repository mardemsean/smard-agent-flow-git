import type { TelemetryPacket } from "../bindings/rust_core";
import { encode_packet } from "../bindings/rust_core";

export function dispatchTelemetry(seq: number): number {
  const pkt: TelemetryPacket = {
    sequence_id: seq,
    latency_ms: 12.5,
    service_slug: "orders-api",
    retryable: true,
  };
  const nextId: number = pkt.sequence_id + 1;
  return encode_packet(pkt) + nextId;
}
