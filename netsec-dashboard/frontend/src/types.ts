export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "refused";

export interface Me {
  username: string;
  demo_mode: boolean;
}

export interface ScopeEntry {
  id: string;
  kind: "cidr" | "host" | "hostname";
  value: string;
  label: string;
  created_at: string;
}

export interface ToolInfo {
  tool: string;
  label: string;
  available: boolean;
  detail: string;
  install_hint: string;
  blurb: string;
  actions: string[];
}

export interface Finding {
  id: string;
  job_id: string;
  tool: string;
  kind: string;
  severity: Severity;
  title: string;
  target: string;
  port: number | null;
  protocol: string;
  service: string;
  product: string;
  version: string;
  cpe: string;
  cve_id: string;
  detail: string;
  result: string;
  created_at: string;
}

export interface JobSummary {
  id: string;
  tool: string;
  action: string;
  mode: "live" | "demo";
  status: JobStatus;
  demo: boolean;
  summary: string;
  error: string;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface HostPort {
  port: number;
  protocol: string;
  state: string;
  service: string;
  product: string;
  version: string;
}

export interface HostRow {
  address: string;
  hostnames: string[];
  state: string;
  ports: HostPort[];
}

export interface PacketRow {
  n: string | number;
  time: string;
  src: string;
  dst: string;
  protocols: string;
  length: string | number;
  info: string;
}

export interface ProtocolStat {
  name: string;
  frames: number;
  bytes: number;
}

export interface JobDetail extends JobSummary {
  params: Record<string, unknown>;
  scope_snapshot: string[];
  raw_output: string;
  extra: {
    hosts?: HostRow[];
    packets?: PacketRow[];
    protocols?: ProtocolStat[];
    compliance?: { pass: number; fail: number; score: number; profile: string };
    filter?: string;
    command?: string[];
    dropped_out_of_scope?: number;
  };
  findings: Finding[];
}

export interface CveRecord {
  cve_id: string;
  severity: string;
  score: string;
  description: string;
  references: string[];
  cpe: string;
  published: string;
  source: string;
  fetched_at: string;
}

export interface AuditEvent {
  id: string;
  created_at: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  detail: string;
  job_id: string;
}

export interface Overview {
  scope_count: number;
  job_counts: Record<string, number>;
  finding_counts: Record<string, number>;
  tools: ToolInfo[];
  live_tools: number;
  recent_jobs: JobSummary[];
  recent_findings: Finding[];
}
