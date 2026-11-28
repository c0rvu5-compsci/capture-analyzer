export interface Capture {
  id: number;
  file_name: string;
  file_path: string;
  analyzed_at: string;
  total_packets: number;
  total_bytes: number;
  note: string | null;
  tags?: string[];
}
export interface ProtocolStat {
  protocol: string;
  packets: number;
  bytes: number;
}
export interface HostStat {
  host: string;
  packets: number;
  bytes: number;
}
export interface Conversation {
  a: string;
  b: string;
  packets: number;
  bytes: number;
}
export interface Overview {
  capture: Capture;
  tags: string[];
  protocols: ProtocolStat[];
  top_hosts: HostStat[];
  top_conversations: Conversation[];
}
export interface Finding {
  severity: "high" | "medium" | "low";
  kind: string;
  description: string;
}
export interface FindingsResponse {
  findings: Finding[];
  notes: string[];
}
export interface PacketRow {
  number: number;
  timestamp: string;
  protocol: string;
  source: string;
  destination: string;
  length: number;
  transport: string | null;
  src_port: number | null;
  dst_port: number | null;
}
export interface PacketPage {
  total: number;
  packets: PacketRow[];
}
export interface PacketDetail {
  summary: PacketRow;
  layers: { layer: string; fields: Record<string, string> }[];
}
export interface Comparison {
  a: Capture;
  b: Capture;
  protocols: { protocol: string; a: number; b: number }[];
  host_changes: { host: string; a: number; b: number }[];
  hosts_in_both: number;
  only_a: string[];
  only_b: string[];
  only_a_count: number;
  only_b_count: number;
}
