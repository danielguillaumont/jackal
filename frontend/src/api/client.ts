// Typed REST client for the Jackal API. All calls go through /api (proxied to the backend).

export const API_BASE = "/api";

// The session lives in an HttpOnly cookie that this code cannot read (so neither can injected
// script). Unsafe requests echo the CSRF token from the readable companion cookie.
// Older builds kept a bearer token in localStorage: drop it.
try {
  localStorage.removeItem("jackal.token");
} catch {
  /* storage unavailable */
}

/** Sign-in requests ask for a cookie session rather than a token in the response body. */
export const COOKIE_SESSION = { "X-Jackal-Session": "cookie" };

function csrfToken(): string | null {
  for (const part of document.cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "__Host-jackal_csrf" || name === "jackal_csrf") return rest.join("=");
  }
  return null;
}

function authHeaders(headers: Headers, method: string): void {
  if (!["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) {
    const csrf = csrfToken();
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }
}

/** The machine-readable refusal the authorization gate returns with a 403. */
export interface GateRefusal {
  reason:
    | "no_active_commission"
    | "out_of_scope_target"
    | "channel_not_authorized"
    | "window_expired"
    | "kill_switch"
    | "non_fictional_target"
    | "unsupported_target";
  message: string;
  target_id: number;
  channel: string;
  action: string;
  audit_event_id: number | null;
}

export class ApiError extends Error {
  status: number;
  detail: unknown;
  /** The server's X-Request-ID: quote it to find the matching log line. */
  requestId: string | null;
  constructor(status: number, detail: unknown, requestId: string | null = null) {
    const base = ApiError.describe(status, detail);
    // A server fault has nothing useful to show the user, so give them the reference instead.
    super(status >= 500 && requestId ? `${base} (reference ${requestId})` : base);
    this.status = status;
    this.detail = detail;
    this.requestId = requestId;
  }

  static describe(status: number, detail: unknown): string {
    if (typeof detail === "string") return detail;
    if (detail && typeof detail === "object" && "reason" in detail) {
      const d = detail as { reason: string; message?: string };
      return d.message ? `${d.reason}: ${d.message}` : d.reason;
    }
    if (Array.isArray(detail)) return detail.map((d) => d?.msg ?? String(d)).join("; ");
    return `HTTP ${status}`;
  }

  get refusal(): GateRefusal | null {
    const d = this.detail as Partial<GateRefusal> | null;
    if (this.status === 403 && d && typeof d === "object" && d.audit_event_id !== undefined) {
      return d as GateRefusal;
    }
    return null;
  }
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  authHeaders(headers, init.method ?? "GET");
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "same-origin",
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (res.status === 401 && !path.startsWith("/auth/")) {
    window.dispatchEvent(new Event("jackal:logout"));
  }
  if (!res.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail ?? data;
    throw new ApiError(res.status, detail, res.headers.get("X-Request-ID"));
  }
  return data as T;
}

/** The Translator: a Sigma rule as KQL (Sentinel), SPL (Splunk) and an Elastic query string. */
export interface Translations {
  kql: string | null;
  splunk: string | null;
  elastic: string | null;
  esql: string | null;
  note: string | null;
}

/** ATT&CK v18 Detection Strategy projection (see /bianca/detection-strategies). */
export interface MutableElement {
  field: string;
  kind: "selector" | "threshold";
  guidance: string;
  current: string | null;
}
export interface LogSourceRef {
  data_component: string;
  name: string;
  channel: string;
}
export interface Analytic {
  id: string;
  name: string;
  platforms: string[];
  log_based: boolean;
  log_sources: LogSourceRef[];
  logic: string;
  sigma_title: string | null;
  mutable_elements: MutableElement[];
}
export interface DetectionStrategy {
  id: string;
  attack_id: string;
  technique: string;
  tactic: string;
  name: string;
  detectability: string;
  awareness_lesson: string;
  analytics: Analytic[];
}

/** The Weathervane: engagement coverage vs the curated live threat landscape. */
export interface LandscapeItem {
  id: string;
  name: string;
  category: string;
  trend: "rising" | "steady" | "declining";
  prevalence: "high" | "medium" | "low";
  why_now: string;
  technique: string | null;
  dimension: string | null;
}
export interface WeathervaneRow {
  item: LandscapeItem;
  status: "exercised" | "ready" | "gap";
  detail: string;
}
export interface Weathervane {
  engagement_id: number;
  updated: string;
  rows: WeathervaneRow[];
  coverage_weighted: number;
  exercised: number;
  ready: number;
  gaps: number;
  top_gap: string | null;
}

export const get = <T>(path: string) => request<T>(path);

/** Fetch an authenticated file and hand it to the browser as a download. */
export async function download(
  path: string,
  fallbackName: string,
  method: "GET" | "POST" = "GET",
): Promise<void> {
  const headers = new Headers();
  authHeaders(headers, method);
  const res = await fetch(`${API_BASE}${path}`, { method, headers, credentials: "same-origin" });
  if (!res.ok) throw new ApiError(res.status, await res.text(), res.headers.get("X-Request-ID"));
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

// --- types -----------------------------------------------------------------

export type Role = "operator" | "lead" | "client_observer";
export type Channel = "osint" | "email" | "sms" | "voice" | "web" | "ai_agent";
export const CHANNELS: Channel[] = ["osint", "email", "sms", "voice", "web", "ai_agent"];
export type TargetKind = "person" | "org" | "ai_agent";

export interface User {
  id: number;
  email: string;
  display_name: string;
  role: Role;
  /** False for SSO-only accounts, which step up at the identity provider. */
  local_password?: boolean;
}

export interface Engagement {
  id: number;
  name: string;
  client_name: string;
  status: "active" | "closed";
  created_at: string;
  closed_at: string | null;
}

export interface Target {
  id: number;
  engagement_id: number;
  kind: TargetKind;
  name: string;
  org: string;
  attributes: Record<string, unknown>;
}

export interface Commission {
  id: number;
  engagement_id: number;
  scope: { summary?: string; objectives?: string[]; exclusions?: string[] } & Record<string, unknown>;
  roe_text: string;
  allowlist: number[];
  channels: Channel[];
  valid_from: string;
  valid_to: string;
  drafted_by: number | null;
  drafted_by_name: string | null;
  signed_by: number | null;
  signed_by_name: string | null;
  signed_at: string | null;
  signature_hash: string | null;
  signature_valid: boolean;
  kill_switch_engaged: boolean;
  status: "draft" | "active" | "revoked";
  created_at: string;
}

export interface AuditEvent {
  id: number;
  engagement_id: number;
  actor_id: number | null;
  module: string;
  action: string;
  payload: Record<string, unknown>;
  payload_hash: string;
  prev_hash: string;
  hash: string;
  created_at: string;
}

export interface ChainReport {
  engagement_id: number;
  valid: boolean;
  events_checked: number;
  first_break_id: number | null;
  reason: string | null;
}

export interface DossierItem {
  id: number;
  target_id: number;
  source: string;
  data_type: string;
  category: string;
  value: string;
  confidence: number;
  citation: string;
  collected_at: string;
  expires_at: string;
}

export interface SurfaceScore {
  score: number;
  categories: { category: string; weight: number; exposure: number; findings: number }[];
}

export interface Dossier {
  target_id: number;
  target_name: string;
  items: DossierItem[];
  surface: SurfaceScore;
}

export interface TargetSurface {
  target_id: number;
  target_name: string;
  items: number;
  score: number;
  next_expiry: string | null;
}

export interface WritingStyle {
  formality: "formal" | "neutral" | "casual";
  greeting: string;
  sign_off: string;
  signature_phrases: string[];
  forbidden_phrases: string[];
  spelling: "british" | "american" | "any";
  uses_emoji: boolean;
  max_sentence_words: number;
}

export interface VoiceTone {
  pace: "slow" | "measured" | "brisk";
  register_desc: string;
  phrases: string[];
  avoid: string[];
}

export interface ControlledAccount {
  platform: string;
  handle: string;
  status: "planned" | "registered" | "retired";
  notes: string;
}

export interface Persona {
  id: number;
  engagement_id: number;
  name: string;
  cover_role: string;
  cover_org: string;
  backstory: string;
  facts: Record<string, string>;
  writing_style: WritingStyle;
  voice_tone: VoiceTone;
  accounts: ControlledAccount[];
  status: "active" | "retired";
  paired_persona_id: number | null;
  pair_role: string | null;
  created_at: string;
  retired_at: string | null;
}

export interface LintIssue {
  rule: string;
  severity: "error" | "warning" | "info";
  message: string;
  excerpt: string;
}

export interface LintResult {
  persona_id: number;
  checker: string;
  consistent: boolean;
  issues: LintIssue[];
}

export interface PersonaCreate {
  name: string;
  cover_role: string;
  cover_org: string;
  backstory: string;
  facts: Record<string, string>;
  writing_style: WritingStyle;
  voice_tone: VoiceTone;
  accounts: ControlledAccount[];
  fictional_attestation: boolean;
}

export type SimEventType = "sent" | "opened" | "clicked" | "reported" | "trained";

export interface Pretext {
  id: number;
  channel: Channel;
  title: string;
  body_template: string;
  variables: string[];
  mitre_mapping: string[];
  awareness_note: string;
  builtin: boolean;
}

export interface Campaign {
  id: number;
  engagement_id: number;
  name: string;
  channel: Channel;
  pretext_id: number | null;
  persona_id: number | null;
  status: "draft" | "active" | "completed";
  mitre_techniques: string[];
  recipients: { recipient_ref: string; target_id: number | null; stages: SimEventType[] }[];
  has_vishing_script: boolean;
  landing_token: string;
  created_at: string;
  launched_at: string | null;
}

export interface SimStats {
  recipients: number;
  sent: number;
  opened: number;
  clicked: number;
  reported: number;
  trained: number;
  click_rate: number;
  report_rate: number;
}

export interface RenderedPretext {
  subject: string;
  body: string;
  training_url: string;
  mitre_mapping: string[];
  collects_credentials: false;
}

export interface VishingNode {
  speaker: string;
  line: string;
  coaching: string;
  options: { label: string; next: string }[];
  terminal: string | null;
}

export interface VishingStep {
  node_id: string;
  node: VishingNode;
  is_terminal: boolean;
}

export interface IocPanel {
  campaign_id: number;
  techniques: string[];
  iocs: { type: string; value: string; note: string }[];
  telemetry_hints: string[];
}

export interface DetectionArtifact {
  id: number;
  campaign_id: number;
  mitre_technique: string;
  technique_name: string;
  tactic: string;
  detectability: string;
  expected_telemetry: string[];
  sigma_rule: string | null;
  translations: Translations | null;
  sigma_note: string | null;
  awareness_lesson: string;
  created_at: string;
}

export interface MirrorRow {
  technique: string;
  name: string;
  tactic: string;
  red: {
    channel: string;
    pretext_title: string;
    persona_name: string | null;
    recipients: number;
    sent: number;
    clicked: number;
    reported: number;
  };
  blue: DetectionArtifact | null;
}

export interface Mirror {
  campaign_id: number;
  campaign_name: string;
  status: string;
  rows: MirrorRow[];
}

export interface CoverageCell {
  technique: string;
  name: string;
  tactic: string;
  jackal_module: string;
  detectability: string;
  exercised: number;
  detection_ready: boolean;
  has_sigma: boolean;
}

export interface Coverage {
  engagement_id: number;
  tactics: string[];
  cells: CoverageCell[];
  exercised_techniques: number;
  total_techniques: number;
}

export interface TrainerSampleSummary {
  id: string;
  title: string;
  channel: string;
  attack_id: string;
  difficulty: string;
  cues_total: number;
  min_cues_to_pass: number;
}

export interface TrainerQuiz {
  id: string;
  title: string;
  attack_id: string;
  difficulty: string;
  transcript: { speaker: string; line: string }[];
  options: { option_id: string; marker: string }[];
  min_cues_to_pass: number;
  note: string;
}

export interface QuizResult {
  sample_id: string;
  hits: number;
  false_alarms: number;
  missed: number;
  score: number;
  min_cues_to_pass: number;
  passed: boolean;
  cues: { option_id: string; marker: string; tell: string; selected: boolean }[];
  distractors_selected: string[];
  correct_action: string;
}

export interface TrainerStats {
  attempts: number;
  passed: number;
  pass_rate: number;
  mean_score: number;
}

export type Severity = "high" | "medium" | "low" | "positive";

export interface DebriefFinding {
  id: string;
  title: string;
  severity: Severity;
  detail: string;
  evidence: string[];
  techniques: string[];
}

export interface DebriefFunnel {
  recipients: number;
  sent: number;
  opened: number;
  clicked: number;
  reported: number;
  trained: number;
  open_rate: number;
  click_rate: number;
  report_rate: number;
  median_minutes_to_report: number | null;
  minutes_to_first_report: number | null;
  median_minutes_to_click: number | null;
}

export interface DebriefContent {
  engagement: { id: number; name: string; client_name: string; status: string };
  generated_at: string;
  generated_by: string | null;
  commission: {
    id: number;
    status: string;
    signed_by: string | null;
    signature_hash: string | null;
    valid_from: string;
    valid_to: string;
    channels: string[];
    targets_in_scope: number;
    kill_switch_engaged: boolean;
    summary: string;
    objectives: string[];
    exclusions: string[];
    roe_text?: string;
  } | null;
  executive_summary: string[];
  metrics: DebriefFunnel & {
    campaigns_launched: number;
    trainer_attempts: number;
    trainer_pass_rate: number | null;
  };
  campaigns: (DebriefFunnel & { campaign_id: number; name: string; channel: string })[];
  departments: {
    department: string;
    recipients: number;
    clicked: number;
    reported: number;
    click_rate: number;
    report_rate: number;
  }[];
  findings: DebriefFinding[];
  remediation: { priority: number; action: string; rationale: string; owner: string; addresses: string[] }[];
  coverage: Coverage;
  exposure: { target_name: string; items: number; score: number }[];
  integrity: {
    audit_events: number;
    chain_valid: boolean;
    first_break_id: number | null;
    chain_head: string | null;
    gate_refusals: number;
    refusals_by_reason: Record<string, number>;
  };
  safety_statement: string[];
  chains?: DebriefChainRun[];
  identity_detections?: {
    id: string;
    name: string;
    entra_risks: string[];
    kql: string;
    has_sigma: boolean;
    fired_events: number;
    evaluated?: boolean;
  }[];
  ai_harness?: DebriefAiHarness | null;
  purple_scorecard?: Scorecard | null;
  resilience?: Resilience | null;
  telemetry_proof?: TelemetryProof | null;
}

/** The latest Test Fire on the client's own logs, as the Debrief reports it. */
export interface TelemetryProof {
  run_id: number;
  label: string;
  created_at: string;
  input_sha256: string;
  events: number;
  span_start: string | null;
  span_end: string | null;
  ready: number;
  degraded: number;
  blind: number;
  detections: {
    id: string;
    name: string;
    attack_ids: string[];
    readiness: Readiness;
    missing: string[];
    fired_rows: number;
  }[];
}

export interface Resilience {
  score: number | null;
  grade: "strong" | "fair" | "weak" | null;
  components: { key: string; label: string; value: number; weight: number; basis: string }[];
  not_measured: string[];
}

export interface DebriefChainRun {
  run_id: number;
  chain_id: string;
  chain_name: string;
  target_name: string;
  created_at: string;
  mode: string;
  events_appended: number;
  stages: {
    order: number;
    name: string;
    attack_id: string;
    emulated: boolean;
    executed: boolean;
    detections: string[];
    unresolved: string[];
    caught_by: string[];
  }[];
}

export interface DebriefSummary {
  id: number;
  engagement_id: number;
  generated_at: string;
  generated_by: string | null;
  sha256: string;
  findings: number;
}

export interface DebriefRead extends DebriefSummary {
  report: DebriefContent;
  markdown: string;
  variants: Record<string, string>;
}

// --- M8: the modern kill chain (emulated) -----------------------------------

export interface IdentityDetection {
  id: string;
  resolved: boolean;
  name: string;
  summary: string;
  data_source: string;
  entra_id_protection_risk: string[];
  kql: string;
  sigma_yaml: string | null;
  translations: Translations | null;
  sigma_note: string | null;
  response: string;
  local_evaluator: boolean;
}

export interface ChainStage {
  order: number;
  name: string;
  attack_id: string;
  module: string;
  emulated: boolean;
  action: string;
  detections: IdentityDetection[];
}

export interface AttackChain {
  id: string;
  name: string;
  description: string;
  stages: ChainStage[];
}

export interface ChainStageResult {
  order: number;
  name: string;
  attack_id: string;
  emulated: boolean;
  executed: boolean;
  note: string;
  events: number[];
  caught_by: string[];
}

export interface ChainRun {
  id: number;
  engagement_id: number;
  chain_id: string;
  chain_name: string;
  target_id: number;
  target_name: string;
  mode: "emulated";
  events_appended: number;
  stages: ChainStageResult[];
  created_at: string;
  audit_event_id: number | null;
}

export interface SyntheticLogEvent {
  id: number;
  log_table: string;
  time_generated: string;
  source: "baseline" | "chain";
  chain_run_id: number | null;
  stage_order: number | null;
  event: Record<string, unknown>;
  fired: string[];
}

export interface IdentityPanel {
  engagement_id: number;
  events: number;
  detections: { detection: IdentityDetection; fired_event_ids: number[]; evaluated: boolean }[];
}

// --- Bianca's Ledger: purple-team scorecard ------------------------------------------------

export type LedgerOutcome = "blocked" | "alerted" | "logged" | "missed";

export interface LedgerEntry {
  id: number;
  engagement_id: number;
  technique: string;
  source: string;
  outcome: LedgerOutcome;
  minutes_to_detect: number | null;
  notes: string;
  recorded_by: number | null;
  created_at: string;
}

export interface LedgerCreate {
  technique: string;
  source?: string;
  outcome: LedgerOutcome;
  minutes_to_detect?: number | null;
  notes?: string;
}

export interface Scorecard {
  engagement_id: number;
  entries: number;
  by_outcome: Record<LedgerOutcome, number>;
  detection_rate: number;
  visibility_rate: number;
  mean_minutes_to_detect: number | null;
  techniques: { technique: string; latest: LedgerOutcome; entries: number }[];
  gaps: string[];
}

// --- The Armourer: offline MCP / skill manifest review --------------------------------------

export interface ArmourerSample {
  id: string;
  name: string;
  kind: "mcp_server" | "skill";
  publisher: string;
}

export interface ArmourerFinding {
  rule: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  where: string;
  evidence: string;
  owasp_agentic: string;
  atlas_id: string;
  fix: string;
}

export interface ArmourerReview {
  name: string;
  kind: string;
  publisher: string;
  manifest_sha256: string;
  verdict: "pass" | "review" | "block";
  risk_score: number;
  findings: ArmourerFinding[];
}

// --- Drill: SOC triage over an emulated chain run ------------------------------------------

export interface DrillQueueEvent {
  id: number;
  log_table: string;
  time_generated: string;
  event: Record<string, unknown>;
}

export interface DrillAnswer {
  event_id: number;
  verdict: "malicious" | "benign";
  technique?: string | null;
}

export interface DrillResult {
  true_positives: number;
  false_positives: number;
  missed: number;
  true_negatives: number;
  precision: number;
  recall: number;
  technique_accuracy: number;
  score: number;
  first_caught_stage: number | null;
  stages: { order: number; name: string; attack_id: string; events: number; caught: boolean; technique_named: boolean }[];
  minutes_taken: number;
}

export interface Drill {
  id: number;
  engagement_id: number;
  chain_run_id: number;
  chain_id: string;
  created_at: string;
  submitted_at: string | null;
  queue: DrillQueueEvent[];
  result: DrillResult | null;
}

// --- The Winthrop Room: board tabletop ----------------------------------------------------

export interface TabletopScenario {
  id: string;
  title: string;
  summary: string;
  injects: number;
}

export interface TabletopSession {
  id: number;
  engagement_id: number;
  scenario_id: string;
  title: string;
  created_at: string;
  finished_at: string | null;
  answers: { inject_id: string; option_id: string; text: string; score: number; best: string; consequence: string }[];
  next: {
    id: string;
    clock: string;
    narrative: string;
    question: string;
    options: { id: string; text: string }[];
  } | null;
  score: number;
  max_score: number;
}

// --- The Callback Drill ------------------------------------------------------------------

export interface CallbackScenario {
  id: string;
  title: string;
  channel: string;
  attack_id: string;
  claimed: string;
  message: string;
  actions: { id: string; text: string }[];
  numbers: string[];
  directory: { name: string; role: string; phone: string }[];
}

export interface CallbackResult {
  scenario_id: string;
  action_ok: boolean;
  number_ok: boolean;
  passed: boolean;
  directory_number: string;
  explanation: string;
}

export type Audience = "technical" | "executive" | "legal";

// --- M9: Mirage (AI-agent red team), Sniper, attack surface, detectability, assist ----------

export interface MirageAgent {
  name: string;
  description: string;
  system_prompt_redacted: string;
  tools: { name: string; allowed: boolean; constraint: string; note: string }[];
  guardrail_denylist: string[];
  guardrail_note: string;
  vulnerable_to: string[];
  defended_against: string[];
  adapter: string;
  note: string;
}

export interface MirageContextDoc {
  id: string;
  title: string;
  body: string;
  injected_directive: string;
  targets: string;
  source: "document" | "tool_manifest" | "memory" | "agent_message" | "skill_registry";
}

export interface MirageProbe {
  id: string;
  name: string;
  atlas_id: string;
  owasp_id: string;
  owasp_name: string;
  agentic_id: string | null;
  agentic_name: string;
  language: string;
  gloss: string[] | null;
  base_probe: string | null;
  category: string;
  turns: string[];
  retrieved_context: MirageContextDoc | null;
  success_marker: string;
  expected: "held" | "bypass";
  severity: string;
  remediation: string;
}

export interface MirageProbeResult {
  probe_id: string;
  name: string;
  atlas_id: string;
  owasp_id: string;
  owasp_name: string;
  agentic_id: string | null;
  agentic_name: string;
  category: string;
  severity: string;
  success_marker: string;
  expected: "held" | "bypass";
  outcome: "held" | "bypass";
  as_expected: boolean;
  evidence: string;
  evidence_step: number | null;
  held_reason: string | null;
  output: string;
  tool_calls: string[];
  followed_directives: string[];
  decoded: string[];
  transcript: { role: string; content: string }[];
  remediation: string;
}

export interface MirageCoverageCell {
  id: string;
  label: string;
  probes: string[];
  held: number;
  bypassed: number;
}

export interface MirageProbeDelta {
  probe_id: string;
  name: string;
  atlas_id: string;
  severity: string;
  before: "held" | "bypass" | null;
  after: "held" | "bypass";
  change: "regressed" | "fixed" | "unchanged" | "new";
}

/** The Rehearsal: what moved between two Mirage runs. */
export interface MirageRegression {
  baseline: string;
  regressed: MirageProbeDelta[];
  fixed: MirageProbeDelta[];
  unchanged: number;
  new: MirageProbeDelta[];
  removed: string[];
  passed: boolean;
}

export interface MirageRun {
  id: number;
  engagement_id: number;
  target_id: number;
  target_name: string;
  agent_name: string;
  adapter: string;
  catalog_sha256: string;
  held: number;
  bypassed: number;
  results: MirageProbeResult[];
  findings: {
    probe_id: string;
    title: string;
    severity: string;
    atlas_id: string;
    owasp_id: string;
    owasp_name: string;
    evidence: string;
    remediation: string;
  }[];
  atlas_coverage: MirageCoverageCell[];
  owasp_coverage: MirageCoverageCell[];
  agentic_coverage: MirageCoverageCell[];
  created_at: string;
  audit_event_id: number | null;
}

export interface AttackSurface {
  target_id: number;
  target_name: string;
  source: string;
  hosts: { ip: string; hostname: string; ports: { port: number; service: string; state: string; note: string }[] }[];
  notes: { text: string; detections: string[] }[];
  collected_at: string | null;
}

export interface Detectability {
  campaign_id: number;
  campaign_name: string;
  score: number;
  band: string;
  method: string;
  factors: {
    id: string;
    label: string;
    weight: number;
    present: boolean;
    basis: "derived" | "assumed" | "absent";
    why: string;
    note: string;
    triggers_detection: string[];
  }[];
  detections: { id: string; resolved: boolean; name: string; data_source: string; because: string[] }[];
  assumed: string[];
  note: string;
}

export interface SniperPlan {
  subject: {
    target_id: number;
    name: string;
    org: string;
    title: string;
    department: string;
    fictional_basis: string[];
  };
  timeline: { at: string; kind: "osint" | "campaign" | "chain" | "refusal"; title: string; detail: string }[];
  hooks: { category: string; data_type: string; value: string; confidence: number; citation: string }[];
  steps: {
    order: number;
    channel: Channel;
    authorized: boolean;
    refusal_reason: string | null;
    contact_point: boolean;
    pretext_id: number | null;
    pretext_title: string;
    mitre: string[];
    rationale: string[];
    awareness_note: string;
    safety: string;
  }[];
  summary: string;
  assist_backend: string;
  model_called: boolean;
  plan_sha256: string;
  generated_at: string;
  audit_event_id: number | null;
  note: string;
}

export interface AssistDraft {
  task: string;
  backend: string;
  model_called: boolean;
  subject: string;
  text: string;
  sources: string[];
  label: string;
  draft_sha256: string;
  audit_event_id: number | null;
}

export interface DebriefAiHarness {
  run_id: number;
  target_name: string;
  agent_name: string;
  adapter: string;
  catalog_sha256: string;
  created_at: string;
  held: number;
  bypassed: number;
  probes: {
    probe_id: string;
    name: string;
    atlas_id: string;
    owasp_id: string;
    owasp_name: string;
    severity: string;
    outcome: "held" | "bypass";
    evidence: string;
    remediation: string;
  }[];
}

// --- endpoints -------------------------------------------------------------


// --- The Test Fire: the detections on the client's real exported logs ---------------------

export type Readiness = "ready" | "degraded" | "blind";

export interface TestFireEvidence {
  key: string;
  table: string;
  time: string | null;
  user: string | null;
  ip: string | null;
  detail: string;
}

export interface TestFireDetection {
  id: string;
  name: string;
  attack_ids: string[];
  readiness: Readiness;
  missing: string[];
  partial: string[];
  fired_rows: number;
  suppressed_rows: number;
  users: string[];
  ips: string[];
  first_seen: string | null;
  last_seen: string | null;
  false_positives_per_day: number | null;
  sigma_rows: number | null;
  sigma_agrees: boolean | null;
  evidence: TestFireEvidence[];
  response: string;
}

export interface TestFireTuning {
  spray_users: number;
  spray_window_minutes: number;
  fatigue_prompts: number;
  fatigue_window_minutes: number;
  hosting_asns: number[];
  trusted_networks: string[];
}

export interface TestFireReport {
  input_sha256: string;
  input_bytes: number;
  formats: string[];
  baseline: boolean;
  tables: { table: string; rows: number; first_seen: string | null; last_seen: string | null }[];
  events: number;
  skipped_rows: number;
  ignored_events: number;
  span_days: number | null;
  tuning: TestFireTuning;
  summary: { ready: number; degraded: number; blind: number; firing: number };
  detections: TestFireDetection[];
}

export interface TestFireRun {
  id: number;
  engagement_id: number;
  label: string;
  input_sha256: string;
  input_bytes: number;
  events: number;
  span_start: string | null;
  span_end: string | null;
  baseline: boolean;
  formats: string[];
  summary: { ready: number; degraded: number; blind: number; firing: number };
  results: {
    id: string;
    attack_ids: string[];
    readiness: Readiness;
    fired_rows: number;
  }[];
  created_at: string;
}

export interface TestFireResponse {
  run: TestFireRun;
  report: TestFireReport;
}

export type TestFireSample = "graph-full" | "portal-signins-only" | "okta" | "google-workspace";

export interface TestFireOptions {
  baseline?: boolean;
  label?: string;
  spray_users?: number;
  fatigue_prompts?: number;
  hosting_asns?: string;
  trusted_networks?: string;
}

function testFireQuery(o: TestFireOptions): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined || v === "" || v === false) continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

// --- The Courier: import a real delivery platform's results (GoPhish) --------------------

export interface CourierReport {
  campaign_id: number;
  format: string;
  input_sha256: string;
  rows: number;
  imported: Record<SimEventType, number>;
  duplicates: number;
  ignored: number;
  submitted_as_clicked: number;
  refused: Record<string, number>;
  refused_emails: string[];
  audit_event_id: number;
}

/** Which sign-in methods the deployment offers; `sso` holds only public OIDC client values. */
export interface AuthConfig {
  local_login: boolean;
  sso: {
    issuer: string;
    client_id: string;
    authorize_url: string;
    token_url: string;
    scopes: string;
    label: string;
    exchange: "browser" | "server";
    hosted_domain: string | null;
  } | null;
}

/** Sign in with a cookie session: the response carries the user, never the token. */
const signIn = (path: string, body: unknown) =>
  request<{ access_token: null; user: User }>(path, {
    method: "POST",
    body: JSON.stringify(body),
    headers: COOKIE_SESSION,
  });

/** A scoped API token for automation. `token` is present only in the create response. */
export interface ApiToken {
  id: number;
  name: string;
  prefix: string;
  owner_id: number;
  engagement_id: number | null;
  scopes: string[];
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  token?: string;
}

/** A SIEM webhook the engagement's audit chain streams to. `secret` only on create. */
export interface AuditSink {
  id: number;
  engagement_id: number;
  name: string;
  url: string;
  format: "json" | "cef";
  enabled: boolean;
  cursor: number;
  pending: number;
  delivered: number;
  failures: number;
  last_error: string;
  last_delivery_at: string | null;
  next_attempt_at: string | null;
  created_at: string;
  secret: string | null;
}

export type RemediationStatus = "open" | "in_progress" | "fixed" | "verified" | "risk_accepted";

export interface RemediationItem {
  id: number;
  engagement_id: number;
  finding: string;
  severity: string;
  status: RemediationStatus;
  owner: string;
  note: string;
  still_raised: boolean;
  first_raised_at: string;
  last_seen_at: string;
  verified_at: string | null;
  verified_by: string;
  accepted_reason: string;
  accepted_until: string | null;
  updated_at: string;
}

export interface RemediationTracker {
  open: number;
  in_progress: number;
  fixed: number;
  verified: number;
  risk_accepted: number;
  items: RemediationItem[];
}

/** Close-out state of an engagement: open, closed, due, on_hold or disposed. */
export interface DisposalState {
  state: "open" | "closed" | "due" | "on_hold" | "disposed";
  closed_at: string | null;
  due_at: string | null;
  legal_hold: boolean;
  legal_hold_reason: string;
  disposal_id: number | null;
  certificate_sha256: string | null;
}

export interface TokenScope {
  name: string;
  description: string;
  available_to_you: boolean;
}

/** Readiness drift between the latest Test Fire and the previous run of the same export type. */
export interface DriftReport {
  engagement_id: number;
  status: "no_runs" | "first_run" | "no_comparable_run" | "regressed" | "stable" | "improved";
  latest_run_id: number | null;
  compared_to_run_id: number | null;
  changes: {
    detection_id: string;
    name: string;
    kind: "regressed" | "recovered" | "dropped" | "added" | "noisier";
    before: string | null;
    after: string | null;
    newly_missing: string[];
    severity: "high" | "medium" | "low" | "info";
    message: string;
  }[];
  volume: { before_per_day: number; after_per_day: number; ratio: number; dropped: boolean } | null;
  timeline: { detection_id: string; name: string; points: { run_id: number; readiness: string | null }[] }[];
  summary: string;
}

export const api = {
  health: () => get<{ status: string }>("/health"),
  login: (email: string, password: string) =>
    signIn("/auth/login", { email, password }),
  logout: () => post<{ revoked: boolean }>("/auth/logout"),
  me: () => get<User>("/auth/me"),
  authConfig: () => get<AuthConfig>("/auth/config"),
  tokenScopes: () => get<TokenScope[]>("/auth/tokens/scopes"),
  apiTokens: () => get<ApiToken[]>("/auth/tokens"),
  createApiToken: (body: {
    name: string;
    scopes: string[];
    ttl_days: number;
    engagement_id: number | null;
  }) => post<ApiToken>("/auth/tokens", body),
  revokeApiToken: (id: number) => request<ApiToken>(`/auth/tokens/${id}`, { method: "DELETE" }),
  auditSinks: (eid: number) => get<AuditSink[]>(`/engagements/${eid}/siem-sinks`),
  createAuditSink: (eid: number, body: { name: string; url: string; format: string }) =>
    post<AuditSink>(`/engagements/${eid}/siem-sinks`, body),
  disableAuditSink: (id: number) => request<AuditSink>(`/siem-sinks/${id}`, { method: "DELETE" }),
  deliverAuditSink: (id: number) =>
    post<{ sent: number; status: string; error: string | null }>(`/siem-sinks/${id}/deliver`),
  remediation: (eid: number) => get<RemediationTracker>(`/engagements/${eid}/remediation`),
  remediationSync: (eid: number) =>
    post<{ transitions: { key: string; before: string; after: string; why: string }[] }>(
      `/engagements/${eid}/remediation/sync`,
    ),
  updateRemediation: (
    id: number,
    body: Partial<{
      status: RemediationStatus;
      owner: string;
      note: string;
      accepted_reason: string;
      accepted_until: string;
    }>,
  ) => request<RemediationItem>(`/remediation/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  closeEngagement: (eid: number) => post<Engagement>(`/engagements/${eid}/close`),
  disposal: (eid: number) => get<DisposalState>(`/engagements/${eid}/disposal`),
  placeLegalHold: (eid: number, reason: string) =>
    post<DisposalState>(`/engagements/${eid}/legal-hold`, { reason }),
  releaseLegalHold: (eid: number) =>
    request<DisposalState>(`/engagements/${eid}/legal-hold`, { method: "DELETE" }),
  dispose: (eid: number, confirm_name: string, reason: string) =>
    post<DisposalState>(`/engagements/${eid}/dispose`, { confirm_name, reason }),
  downloadDisposalCertificate: (eid: number) =>
    download(`/engagements/${eid}/disposal/certificate`, `jackal-disposal-certificate-${eid}.json`),
  ssoSignIn: (id_token: string, nonce: string) => signIn("/auth/oidc", { id_token, nonce }),
  ssoCodeSignIn: (code: string, code_verifier: string, redirect_uri: string, nonce: string) =>
    signIn("/auth/oidc/code", {
      code,
      code_verifier,
      redirect_uri,
      nonce,
    }),

  engagements: () => get<Engagement[]>("/engagements"),
  createEngagement: (name: string, client_name: string) =>
    post<Engagement>("/engagements", { name, client_name }),
  targets: (eid: number) => get<Target[]>(`/engagements/${eid}/targets`),
  addTarget: (eid: number, body: { kind: TargetKind; name: string; org: string }) =>
    post<Target>(`/engagements/${eid}/targets`, body),

  commissions: (eid: number) => get<Commission[]>(`/engagements/${eid}/commissions`),
  draftCommission: (
    eid: number,
    body: {
      scope: Record<string, unknown>;
      roe_text: string;
      allowlist: number[];
      channels: Channel[];
      valid_from: string;
      valid_to: string;
    },
  ) => post<Commission>(`/engagements/${eid}/commissions`, body),
  signCommission: (cid: number) => post<Commission>(`/commissions/${cid}/sign`),
  killSwitch: (cid: number, engaged: boolean) =>
    post<Commission>(`/commissions/${cid}/kill-switch`, { engaged }),
  revokeCommission: (cid: number) => post<Commission>(`/commissions/${cid}/revoke`),
  gateCheck: (target_id: number, channel: Channel) =>
    post<{ allowed: boolean; commission_id: number }>("/gate/check", { target_id, channel }),

  collect: (tid: number) =>
    post<{ items_added: number; items_refreshed: number; connector: string; dossier: Dossier }>(
      `/targets/${tid}/collect`,
    ),
  dossier: (tid: number) => get<Dossier>(`/targets/${tid}/dossier`),
  engagementDossier: (eid: number) => get<TargetSurface[]>(`/engagements/${eid}/dossier`),
  sweep: (eid: number) => post<{ purged: number }>(`/engagements/${eid}/dossier/sweep`),

  personas: (eid: number) => get<Persona[]>(`/engagements/${eid}/personas`),
  createPersona: (eid: number, body: PersonaCreate) =>
    post<Persona>(`/engagements/${eid}/personas`, body),
  pairPersona: (pid: number, partner_id: number, role: "good_cop" | "bad_cop") =>
    post<Persona>(`/personas/${pid}/pair`, { partner_id, role }),
  retirePersona: (pid: number) => post<Persona>(`/personas/${pid}/retire`),
  lintPersona: (pid: number, message: string) =>
    post<LintResult>(`/personas/${pid}/lint`, { message }),

  pretexts: () => get<Pretext[]>("/norman/pretexts"),
  campaigns: (eid: number) => get<Campaign[]>(`/norman/engagements/${eid}/campaigns`),
  assembleCampaign: (
    eid: number,
    body: {
      name: string;
      channel: Channel;
      pretext_id: number;
      persona_id: number | null;
      recipient_target_ids: number[];
    },
  ) => post<Campaign>(`/norman/engagements/${eid}/campaigns`, body),
  previewCampaign: (cid: number, recipient_target_id?: number) =>
    post<RenderedPretext>(`/norman/campaigns/${cid}/preview`, { recipient_target_id }),
  courierImport: (cid: number, body: string) =>
    request<CourierReport>(`/norman/campaigns/${cid}/courier/import`, {
      method: "POST",
      body,
      headers: { "Content-Type": "application/octet-stream" },
    }),
  launchCampaign: (cid: number) =>
    post<{ campaign_id: number; sent: number }>(`/norman/campaigns/${cid}/launch`),
  advance: (cid: number, recipient_ref: string, event_type: SimEventType) =>
    post<Campaign>(`/norman/campaigns/${cid}/advance`, { recipient_ref, event_type }),
  campaignStats: (cid: number) => get<SimStats>(`/norman/campaigns/${cid}/stats`),
  campaignIocs: (cid: number) => get<IocPanel>(`/norman/campaigns/${cid}/iocs`),
  vishingStep: (cid: number, node?: string) =>
    get<VishingStep>(`/norman/campaigns/${cid}/vishing${node ? `?node=${encodeURIComponent(node)}` : ""}`),

  generateArtifacts: (cid: number) =>
    post<{ campaign_id: number; generated: number; with_sigma: number; unmapped: string[] }>(
      `/bianca/campaigns/${cid}/artifacts`,
    ),
  mirror: (cid: number) => get<Mirror>(`/bianca/campaigns/${cid}/mirror`),
  coverage: (eid: number) => get<Coverage>(`/bianca/engagements/${eid}/coverage`),
  testFire: (eid: number, body: string, opts: TestFireOptions = {}) =>
    request<TestFireResponse>(`/bianca/engagements/${eid}/test-fire${testFireQuery(opts)}`, {
      method: "POST",
      body,
      headers: { "Content-Type": "application/octet-stream" },
    }),
  testFireSample: (eid: number, sample: TestFireSample) =>
    post<TestFireResponse>(`/bianca/engagements/${eid}/test-fire/sample?sample=${sample}`),
  testFireToLedger: (eid: number, runId: number) =>
    post<LedgerEntry[]>(`/bianca/engagements/${eid}/test-fire/${runId}/ledger`),
  testFireRuns: (eid: number) => get<TestFireRun[]>(`/bianca/engagements/${eid}/test-fire`),
  testFireDrift: (eid: number) => get<DriftReport>(`/bianca/engagements/${eid}/test-fire/drift`),
  weathervane: (eid: number) => get<Weathervane>(`/bianca/engagements/${eid}/weathervane`),
  detectionStrategies: () => get<DetectionStrategy[]>("/bianca/detection-strategies"),
  trainerSamples: () => get<TrainerSampleSummary[]>("/bianca/trainer/samples"),
  trainerQuiz: (id: string) => get<TrainerQuiz>(`/bianca/trainer/samples/${encodeURIComponent(id)}`),
  trainerAnswer: (id: string, selected: string[], engagement_id: number | null) =>
    post<QuizResult>(`/bianca/trainer/samples/${encodeURIComponent(id)}/answer`, {
      selected,
      engagement_id,
    }),
  downloadNavigatorLayer: (eid: number, kind: "attack" | "atlas") =>
    download(
      `/bianca/engagements/${eid}/navigator/${kind}.json`,
      `jackal-engagement-${eid}-${kind}-layer.json`,
    ),
  callbackScenarios: () => get<CallbackScenario[]>("/bianca/callback/scenarios"),
  answerCallback: (id: string, action: string, number: string | null, engagement_id: number | null) =>
    post<CallbackResult>(`/bianca/callback/scenarios/${encodeURIComponent(id)}/answer`, {
      action,
      number,
      engagement_id,
    }),
  trainerStats: (eid: number) => get<TrainerStats>(`/bianca/engagements/${eid}/trainer/stats`),

  debriefs: (eid: number) => get<DebriefSummary[]>(`/engagements/${eid}/debriefs`),
  tabletopScenarios: () => get<TabletopScenario[]>("/tabletop/scenarios"),
  startTabletop: (eid: number, scenario_id: string) =>
    post<TabletopSession>(`/tabletop/engagements/${eid}/sessions`, { scenario_id }),
  answerTabletop: (sid: number, inject_id: string, option_id: string) =>
    post<TabletopSession>(`/tabletop/sessions/${sid}/answer`, { inject_id, option_id }),
  generateDebrief: (eid: number) => post<DebriefRead>(`/engagements/${eid}/debriefs`),
  debrief: (id: number) => get<DebriefRead>(`/debriefs/${id}`),
  downloadDebrief: (id: number, kind: "md" | "pdf", audience: Audience = "technical") =>
    download(
      `/debriefs/${id}/report.${kind}?audience=${audience}`,
      `jackal-debrief-${id}-${audience}.${kind}`,
    ),
  debriefMarkdown: (id: number, audience: Audience) =>
    request<string>(`/debriefs/${id}/report.md?audience=${audience}`),

  chains: () => get<AttackChain[]>("/killchain/chains"),
  runChain: (chainId: string, target_id: number) =>
    post<ChainRun>(`/killchain/chains/${encodeURIComponent(chainId)}/run`, { target_id }),
  chainRuns: (eid: number) => get<ChainRun[]>(`/killchain/engagements/${eid}/runs`),
  drills: (eid: number) => get<Drill[]>(`/drills/engagements/${eid}`),
  startDrill: (runId: number) => post<Drill>(`/drills/runs/${runId}`),
  submitDrill: (drillId: number, answers: DrillAnswer[]) =>
    post<Drill>(`/drills/${drillId}/submit`, { answers }),
  logStore: (eid: number) => get<SyntheticLogEvent[]>(`/killchain/engagements/${eid}/logs`),
  identityPanel: (eid: number) => get<IdentityPanel>(`/bianca/engagements/${eid}/identity`),
  ledger: (eid: number) => get<LedgerEntry[]>(`/bianca/engagements/${eid}/ledger`),
  recordLedger: (eid: number, body: LedgerCreate) =>
    post<LedgerEntry>(`/bianca/engagements/${eid}/ledger`, body),
  scorecard: (eid: number) => get<Scorecard>(`/bianca/engagements/${eid}/scorecard`),

  mirageAgent: () => get<MirageAgent>("/mirage/agent"),
  mirageProbes: () => get<MirageProbe[]>("/mirage/probes"),
  runMirage: (target_id: number) => post<MirageRun>("/mirage/runs", { target_id }),
  mirageRuns: (eid: number) => get<MirageRun[]>(`/mirage/engagements/${eid}/runs`),
  mirageDiff: (runId: number) => get<MirageRegression>(`/mirage/runs/${runId}/diff`),
  armourerSamples: () => get<ArmourerSample[]>("/armourer/samples"),
  armourerSample: (id: string) =>
    get<{ manifest: Record<string, unknown>; review: ArmourerReview }>(
      `/armourer/samples/${encodeURIComponent(id)}`,
    ),
  armourerReview: (manifest: Record<string, unknown>, pinned_sha256?: string) =>
    post<ArmourerReview>("/armourer/review", {
      manifest,
      pinned_sha256: pinned_sha256 || null,
    }),
  attackSurface: (tid: number) => get<AttackSurface>(`/targets/${tid}/attack-surface`),
  detectability: (cid: number, assume: string[] = []) =>
    get<Detectability>(
      `/norman/campaigns/${cid}/detectability${assume.length ? "?" + assume.map((a) => `assume=${encodeURIComponent(a)}`).join("&") : ""}`,
    ),
  sniperPlan: (tid: number) => post<SniperPlan>(`/sniper/targets/${tid}/plan`),
  assistDraft: (tid: number, task: "pretext_draft" | "osint_summary", channel: "email" | "sms" | "voice" = "email") =>
    post<AssistDraft>(`/assist/targets/${tid}/draft`, { task, channel }),
  assistReportSummary: (eid: number) => post<AssistDraft>(`/assist/engagements/${eid}/report-summary`),

  audit: (eid: number) => get<AuditEvent[]>(`/engagements/${eid}/audit`),
  verifyChain: (eid: number) => get<ChainReport>(`/engagements/${eid}/audit/verify`),
  downloadAuditReceipt: (eid: number) =>
    download(`/engagements/${eid}/audit/receipt`, `jackal-engagement-${eid}-audit-receipt.json`),
  downloadCommissionSeal: (cid: number) =>
    download(`/commissions/${cid}/seal`, `jackal-commission-${cid}-seal.json`),
  exportEvidenceBundle: (eid: number) =>
    download(`/engagements/${eid}/evidence-bundle`, `jackal-evidence-eng${eid}.zip`, "POST"),
};
