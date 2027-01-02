export type Risk = "read" | "write" | "destructive";
export type DataClass = "credential" | "financial" | "personal";
export type Role = "admin" | "approver" | "publisher" | "reviewer" | "auditor";

export type Auth =
  | { type: "none" | "bearer" | "basic" }
  | { type: "header" | "query"; name: string }
  | { type: "client_credentials"; token_url: string; client_id: string; scope: string };

/** Whose identity the API sees, where that is each caller's own. Absent: every caller shares the credential. */
export type Identity = {
  /** `token_exchange`, `user_connection`, or a mode of a later version, which this console names and cannot set. */
  mode: string;
  token_url?: string;
  client_id?: string;
  /**
   * Token exchange: the issuer whose sign-ins are exchanged. User connection: the name that the
   * API's authorization server gives itself in its answers, where it gives one.
   */
  issuer?: string;
  audience?: string;
  scope?: string;
  /** User connection: where a person signs in at the API, and where the gateway hands tokens back. */
  authorization_url?: string;
  revocation_url?: string;
  /** User connection: how the gateway's client proves itself at the token address. */
  client_auth?: "basic" | "post";
  /** User connection at an upstream MCP server: the server's address, which every token is asked for and sent to. */
  resource?: string;
  /** What the server's own document calls it, where that is an address above its own. */
  resource_as?: string;
  /** Where the gateway read the sign-in addresses. Empty where an operator wrote them by hand. */
  found_at?: string;
  /** The sign-in server says that it names itself in every answer, so an answer without its name is refused. */
  iss_required?: boolean;
};

/** What the gateway read from an upstream MCP server about where people sign in, before anything is stored. */
export interface SignInFound {
  found_at: string;
  resource: string;
  issuer: string;
  /** Further sign-in servers that the server names, where it names any. The gateway uses the first. */
  others?: string[];
  authorization_url: string;
  token_url: string;
  revocation_url: string;
  scope: string;
  /** How the sign-in server takes a client secret, among the two ways this version knows. Empty where it takes neither. */
  client_auth: ("basic" | "post")[];
  iss_required: boolean;
  /** Stands for exactly these addresses. Sent back, so that what is stored is what was shown. */
  mark: string;
  /** Where the sign-in server sends a person back to. To be registered there for the gateway's client. */
  redirect_uri: string;
}

/** An account that a person, or an administrator for an agent, connected at an API. */
export interface Connection {
  id: string;
  service: string | null;
  service_name: string | null;
  /** Whose calls go out with it: `user:…` or `consumer:<agent>`. */
  owner: string;
  /** The agent's id, where it is an agent's. */
  agent: string | null;
  /** The reading account of an upstream MCP server: it lists the tools, and no call goes out with it. */
  reader?: boolean;
  made_by: string;
  /** The account's identifier at the API, where its token says. */
  account: string;
  /** What the API calls the account, such as a user name, where it says. For reading only. */
  account_name?: string;
  scope: string;
  since: string | null;
  used: string | null;
  /** Whether the gateway can renew it without the person. */
  renews: boolean;
}
/** What "My connections" shows: each service that connects accounts, with the person's own connection where there is one. */
/** `stopped`: an operator stopped the service. Nothing can be connected there, and ending a connection hands nothing back. */
export type MyService = { service: string; service_name: string; connected: boolean; stopped?: boolean } & Partial<Connection>;
export interface MyConnections {
  label: string;
  /** What an address made for this person carries. It names nobody. */
  for: string;
  services: MyService[];
}

export interface Me {
  label: string;
  roles: Role[];
  version: string;
  public_url: string;
  two_person_review: boolean;
  issuers: string[];
  operator_issuer?: string | null;
  /** True where the person signed in through the company's provider and not with a token. */
  through_provider?: boolean;
  /** What the console repeats in a header of each changing request of such a session. */
  console?: string | null;
  /** What the provider calls the person. Shown beside `label`, which is what rules and records go by. */
  name?: string | null;
  /** True for a person without a console role: they reach their own connections and nothing else. */
  member?: boolean;
  /** Whether a service of this gateway lets people connect an account, and this person signed in as a person. */
  connects?: boolean;
}
/** What the sign-in page offers. */
export interface SignInOptions {
  provider: boolean;
  issuer: string | null;
  tokens: boolean;
}
export interface OpenSession {
  person: string;
  name: string;
  issuer: string;
  subject: string;
  roles: Role[];
  since: string;
  until: string;
}
export interface Finding {
  severity: "info" | "warning" | "high";
  code: string;
  message: string;
}
export interface Tool {
  name: string;
  title: string;
  description: string;
  input_schema: unknown;
  output_schema?: unknown;
  risk: Risk;
  idempotent: boolean;
  deprecated: boolean;
  tags: string[];
  binding: { type?: string; method?: string; path?: string; [k: string]: unknown };
  sensitive: { path: string; class: DataClass; direction: string }[];
  findings: Finding[];
  quality: number;
  est_tokens: number;
  hash: string;
}
export interface Catalog {
  title: string;
  version: string;
  tools: Tool[];
  servers: string[];
}
export interface Diff {
  added: string[];
  removed: string[];
  changed: { name: string; fields: string[]; breaking: string[]; security: string[] }[];
  unchanged: number;
}
export interface Settings {
  timeout_ms: number;
  max_response_bytes: number;
  retries: number;
  quarantine_on_drift: boolean;
}
export interface Service {
  id: string;
  slug: string;
  name: string;
  kind: "http" | "mcp";
  owner: string;
  source_url: string;
  auth: Auth;
  identity?: Identity;
  settings: Settings;
  last_check: { at: string; result: string; message: string } | null;
  /** Who chose the source URL. They count as authors of what is read from it. Empty if nobody is on record. */
  source_set_by?: string[];
  /** Present while the source differs from the live revision and no reviewer has decided about it. */
  drift?: { catalog: string; tools: string[]; since: string };
  /** A reviewer's last decision to keep the live revision over what the source said then. */
  kept_over?: { catalog: string; live: string; by: string; at: string; note: string; how?: string; carried_to?: string };
  live: null | {
    id: string;
    number: number;
    base_url: string;
    tools: { total: number; enabled: number; read: number; write: number; destructive: number; tokens: number; quality: number };
  };
  pending: null | { id: string; number: number; origin: string; catalog: string };
  /** Present while an operator has stopped the service: no call of it leaves the gateway. */
  stopped?: { by: string; at: string; reason: string };
  /** The calls and undos that are at its API right now, on every replica. On the page of one service. */
  at_upstream?: number;
  credential_origin: string | null;
  /** The last change of the credential. Nobody is named where 0.1.0 stored it. */
  credential_changed?: { by: string | null; at: string; stored: boolean } | null;
  /** Where callers' sign-in tokens go, for a service that exchanges them, as it is for the API called now. */
  tokens_sent_to?: TokensSentTo;
  /** For an upstream MCP server where people sign in: the one account that the gateway lists its tools with. */
  reading_account?: {
    connected: boolean;
    id?: string;
    account?: string;
    account_name?: string;
    made_by?: string;
    since?: string | null;
    used?: string | null;
    renews?: boolean;
    /** An account that somebody signed in to for it and has not confirmed yet. Nothing is read with it. */
    waits?: { mark: string; account: string; account_name: string; by: string; at: string; by_you: boolean };
  };
  /** Present while such a server names other sign-in addresses than the ones this service holds. */
  sign_in_moved?: {
    issuer: string;
    authorization_url: string;
    token_url: string;
    revocation_url?: string;
    mark: string;
    since: string;
    /** The reviewer who decided that the addresses the service holds stay. */
    kept_by?: string;
  };
  /**
   * Another way for this service's calls to reach the API that one person stored under tools that are in use: another shared
   * credential or none, another host, or another setting for each caller's own identity. Nothing of it is in effect until a
   * second person approved it.
   */
  credential_change?: {
    /** How one shared credential would be sent. `none` beside `identity`, and where calls would go out without a credential. */
    auth: Auth;
    /** The setting for each caller's own identity as it would be. Absent for one shared credential, and for none. */
    identity?: Identity;
    /** The host that its secret is bound to. */
    origin: string | null;
    by: string;
    at: string;
    mark: string;
    stored_by_you?: boolean;
    /** The service has another setting than the one this was stored beside. It cannot be put in effect any more, only taken away. */
    lapsed?: boolean;
  };
  breaker: string;
  revisions?: RevisionRow[];
}
/**
 * Where every caller's sign-in token is sent. `same_machine` is there only where the token address leads to the
 * same machine as the API under another name: the API's origin, and the address and port that both reach.
 */
export interface TokensSentTo {
  address: string | null;
  published: boolean;
  encrypted: boolean | null;
  same_machine?: { api: string; at: string };
}
export interface RevisionRow {
  id: string;
  number: number;
  status: string;
  origin: string;
  created_by: string;
  created_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string;
  tools: number;
}
export interface Override {
  enabled?: boolean;
  risk?: Risk;
  description?: string;
  /** The reviewer accepts what the API definition declares about this tool (x-effect), and the risk follows it. */
  accept_effect?: boolean;
  /** The reviewer also accepts the declared preview, so that form of the call is not confirmed. */
  accept_preview?: boolean;
}
export type EffectClass = "read" | "reversible" | "compensable" | "irreversible";
/** What a reviewer at the gateway declared about a tool of an upstream MCP server, which cannot say it itself. */
export interface ReviewerDeclared {
  class: EffectClass;
  /** The tool of the same server that undoes it, by its name in the revision. */
  undo?: string | null;
  within?: string | null;
  within_spoken?: string | null;
  by: string;
  at: string;
}
/** What the API definition declares a tool does. It is published to agents only while it is in force. */
export interface Declared {
  class: EffectClass;
  risk: Risk;
  summary: string;
  in_force: boolean;
  /** A reviewer accepted the declared class. */
  accepted: boolean;
  /** The form of the call that the definition says changes nothing. It counts only once accepted by name. */
  preview: { parameter: string; value: unknown } | null;
  preview_accepted: boolean;
}
export interface Revision extends Omit<RevisionRow, "tools"> {
  base_url: string;
  catalog: Catalog;
  overrides: Record<string, Override>;
  diff: Diff | null;
  edited_by: string[];
  /** Operators who chose the address the content was read from, or asked for the check that found it. */
  contributors?: string[];
  /** Names the revision and, after a dot, the credential below. An approval sends it back. */
  content_hash: string;
  /** The credential that calls of this revision would carry. Part of what is approved. Never the secret. */
  credential?: {
    /** Raised by every store, replace and remove. */
    version: number;
    stored: boolean;
    auth: Auth;
    /** Set where the API sees each caller as themselves. */
    identity?: Identity;
    /**
     * Where every caller's sign-in token is sent, for token exchange: the address in use, whether it is the one the
     * issuer publishes (none is written), and whether the way there is encrypted. The address is null while the
     * issuer's metadata cannot be read.
     */
    tokens_sent_to?: TokensSentTo;
    /** The host the secret is bound to. */
    origin: string | null;
    /** Who last stored or removed it. Nobody is named where 0.1 did. */
    by: string | null;
    at: string | null;
    /** Whether calls of this revision carry it: one is stored, and for the host this revision calls. */
    sent: boolean;
    /** The reader made the last change of it. With two-person review they cannot approve what carries it. */
    set_by_you?: boolean;
  };
  effective: { name: string; exposed_name: string; enabled: boolean; risk: Risk; description: string; est_tokens: number; declared?: Declared | null;
    /** A reviewer can declare whether this tool can be undone: it is a tool of an upstream MCP server. */
    reviewer_declares?: boolean; reviewer_declared?: ReviewerDeclared | null;
    /** What was declared for the text before this one. It holds no longer. */
    reviewer_declared_before?: ReviewerDeclared | null }[];
  previous?: Record<string, Tool>;
  previous_base_url?: string;
  service: { id: string; slug: string; name: string; kind: string; source_set_by?: string[] | null };
}
export type ConfirmBy = "client" | "inbox" | "client_or_inbox";
export interface Member {
  service_id: string;
  include: string[];
  exclude: string[];
}
export interface AccessRule {
  subject: string;
  max_risk: Risk;
  tools: string[];
  skip_confirmation: boolean;
}
export interface Server {
  id?: string;
  slug: string;
  name: string;
  instructions: string;
  mode: "direct" | "search";
  enabled: boolean;
  members: Member[];
  prefix_names: boolean;
  access: AccessRule[];
  confirm_at: Risk | null;
  /** Who is asked: the person at the agent's client, an approver, or the client where it can ask. */
  confirm_by?: ConfirmBy;
  /** How long a call is held open for an approver, in seconds. */
  approval_wait_seconds?: number;
  /** Keeps the arguments of calls that can be undone, sealed, so that an approver can take them back. */
  keep_for_undo?: boolean;
  /** The most that is kept for undo on this server, in MiB. */
  undo_keep_mib?: number;
  redact: DataClass[];
  rate_per_minute: number;
  created_at?: string;
}
/** A name that more than one tool would answer to. Neither tool is offered until one is left out. */
export interface Clash {
  name: string;
  tools: { service: string | null; tool: string }[];
}
/** An access rule that matches nobody as the gateway is set up. */
export interface Unmatched {
  subject: string;
  reason: string;
}
export type ServerRow = Server & { url: string; tools: number; tokens: number; clashes: Clash[]; unmatched: Unmatched[] };
export type ServerView = Server & {
  url: string;
  clashes: Clash[];
  unmatched: Unmatched[];
  tools: {
    name: string;
    title: string;
    risk: Risk;
    service: string;
    est_tokens: number;
    description: string;
    allowed: boolean;
    digest: string;
    effect?: { class: EffectClass; summary: string; declared_by?: string } | null;
  }[];
};
export interface Key {
  id: string;
  name: string;
  hint: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  active: boolean;
  /** The operator who issued it. Keys from before 0.2 do not say. */
  issued_by?: string | null;
}
/** One value of a call, as an approver is shown it. */
export interface ArgumentLine {
  name: string;
  value: string;
  /** A part of the value is left out here, and the value says how much. */
  shortened: boolean;
  /** The server masks this kind of data, so the page covers the value until it is asked for. */
  sensitive: boolean;
}
export interface ArgumentPage {
  lines: ArgumentLine[];
  values: number;
  shortened: number;
  left_out: number;
  not_shown: string;
  unreadable?: boolean;
}
/** A call that waits, or waited, for an approver. */
export interface ApprovalRequest {
  id: string;
  status: "waiting" | "approved" | "refused" | "used" | "expired";
  requested_at: string;
  expires_at: string;
  caller: string;
  client: string;
  agent: { id: string; slug: string; name: string; owner: string; purpose: string } | null;
  server: { slug: string; name: string };
  service: string;
  tool: string;
  title: string;
  risk: Risk;
  effect: { class: string | null; text: string; declared_by?: string | null };
  argument_names: string[];
  decided_by: string | null;
  decided_at: string | null;
  note: string;
  by_key_issuer: boolean;
  tool_changed: boolean;
  may_approve?: boolean;
  why_not?: string | null;
  issued_key?: boolean;
  may_refuse?: boolean;
  stopped?: "caller" | "everything" | "service" | null;
  /** The values, for approvers, while the request has them. */
  arguments?: ArgumentPage;
}
export interface Inbox {
  waiting: ApprovalRequest[];
  closed: ApprovalRequest[];
  approver: boolean;
  decision_minutes: number;
  two_person_review: boolean;
}
/** A stop that an operator put on one agent, on one person, or on all agent traffic. */
export interface Pause {
  subject: string;
  by: string;
  at: string;
  reason: string;
}
/** An agent or application that connects with a key. The API called it a consumer at first, and still answers to that. */
export interface Agent {
  id: string;
  slug: string;
  name: string;
  owner: string;
  purpose?: string;
  disabled: boolean;
  daily_quota: number;
  created_at: string;
  keys: Key[];
  status: "active" | "paused";
  paused_by?: string;
  paused_at?: string;
  pause_reason?: string;
  last_seen: string | null;
  /** Its calls that are at an upstream API right now. A pause does not take these back. */
  at_upstream: number;
  /** The accounts connected for the agent itself. Only the agent's own page carries them. */
  connections?: Connection[];
}
export type Consumer = Agent;
/** Whether all agent traffic is stopped, and what a stop would not take back. */
export interface StopState {
  stop: Pause | null;
  paused: number;
  services_stopped: number;
  at_upstream: number;
  current: boolean;
  approvals_waiting: number;
}
export interface PauseRow extends Pause {
  kind: "agent" | "user" | "service" | "everything";
  agent: { id: string; slug: string; name: string } | null;
  service?: { id: string; slug: string; name: string } | null;
  at_upstream: number;
}
export type OperatorRow = Key & { roles: Role[] };
export interface AuditRow {
  chain: string;
  seq: number;
  at: string;
  kind: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  detail: Record<string, unknown>;
  hash: string;
}
export interface Overview {
  services: number;
  live_services: number;
  servers: number;
  tools: number;
  consumers: number;
  agents: number;
  paused: number;
  services_stopped: number;
  stop: Pause | null;
  pending: { id: string; number: number; origin: string; created_at: string; created_by: string; service: string; tools: number }[];
  hours: { hour: string; outcome: string; calls: number; stopped: boolean }[];
  top_tools: { tool: string; calls: number }[];
  model_providers: number;
  model_routes: number;
  /** What waits for a person: calls for an approver, changes of an API for a reviewer. */
  waiting: { approvals: number; reviews: number };
  /** Who called a tool or a model in the last 24 hours. */
  active: {
    callers: number;
    agents: number;
    busiest: { caller: string; agent: string | null; name: string | null; calls: number; last: string; paused: boolean }[];
  };
  /** What the gateway itself stopped in the last 24 hours, by reason, the most frequent first. */
  stopped: { reason: string; calls: number; outcomes: { kind: "call" | "model"; outcome: string; calls: number }[] }[];
  /** Model usage of the day in UTC, over all callers. The cost is in millionths of a US dollar. */
  today: {
    tokens: number;
    input_tokens: number;
    output_tokens: number;
    cached_tokens: number;
    cost_micro: number;
    requests: number;
    estimated_requests: number;
    resets_in_seconds: number;
  };
}
/** Where notices about waiting calls go. The address itself is never sent to the console. */
export interface Notifications {
  approvals: { configured: boolean; format?: "generic" | "slack"; host?: string | null; signed?: boolean; refused?: string | null };
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    /** The whole answer, where a page needs more of it than the sentence. */
    public body?: unknown,
  ) {
    super(message);
  }
}

/** What shows the gateway that a request comes from this console. A session from the company's sign-in has a value of its own. */
let fromConsole = "1";
export function sentFromConsole(value: string | null | undefined) {
  fromConsole = value || "1";
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "X-Kronborg-Console": fromConsole };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let r: Response;
  try {
    r = await fetch(`/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "The gateway did not answer. Check that it is running.");
  }
  const text = await r.text();
  let v: unknown = null;
  try {
    v = text ? JSON.parse(text) : null;
  } catch {
    v = { error: text };
  }
  if (!r.ok) throw new ApiError(r.status, (v as { error?: string } | null)?.error || `The gateway answered ${r.status}.`, v);
  return v as T;
}
