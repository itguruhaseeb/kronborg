use prometheus::{HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry, TextEncoder, core::Collector};

pub struct Metrics {
    registry: Registry,
    pub calls: IntCounterVec,
    pub call_seconds: HistogramVec,
    pub upstream_seconds: HistogramVec,
    pub requests: IntCounterVec,
    pub auth_failures: IntCounterVec,
    pub redactions: IntCounterVec,
    pub config_epoch: IntGauge,
    pub config_age: IntGauge,
    pub pending_revisions: IntGauge,
    pub pauses: IntGauge,
    pub model_requests: IntCounterVec,
    pub model_tokens: IntCounterVec,
    pub model_first_byte_seconds: HistogramVec,
    pub audit_removals: IntCounterVec,
    pub audit_retention_passes: IntCounterVec,
    pub approvals: IntCounterVec,
    pub approvals_waiting: IntGauge,
    pub approvals_held: IntGauge,
    pub approval_notices: IntCounterVec,
    pub policy_outcomes: IntCounterVec,
}

const BUCKETS: &[f64] = &[0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let reg = |c: Box<dyn Collector>| registry.register(c).expect("metric names are unique");
        let counter = |name: &str, help: &str, labels: &[&str]| {
            let c = IntCounterVec::new(Opts::new(name, help), labels).expect("valid metric");
            reg(Box::new(c.clone()));
            c
        };
        let histogram = |name: &str, help: &str, labels: &[&str]| {
            let h = HistogramVec::new(HistogramOpts::new(name, help).buckets(BUCKETS.to_vec()), labels).expect("valid metric");
            reg(Box::new(h.clone()));
            h
        };
        let gauge = |name: &str, help: &str| {
            let g = IntGauge::new(name, help).expect("valid metric");
            reg(Box::new(g.clone()));
            g
        };
        Self {
            calls: counter("kronborg_tool_calls_total", "Tool calls by outcome.", &["server", "service", "tool", "outcome"]),
            call_seconds: histogram("kronborg_tool_call_seconds", "Tool call time, including the upstream.", &["server"]),
            upstream_seconds: histogram("kronborg_upstream_seconds", "Time spent waiting for upstreams.", &["service"]),
            requests: counter("kronborg_mcp_requests_total", "MCP requests.", &["method", "era", "status"]),
            auth_failures: counter("kronborg_auth_failures_total", "Rejected credentials.", &["plane"]),
            redactions: counter("kronborg_redactions_total", "Values masked in responses.", &["class"]),
            config_epoch: gauge("kronborg_config_epoch", "Configuration version this replica serves."),
            config_age: gauge("kronborg_config_age_seconds", "Seconds since this replica last confirmed its configuration."),
            pending_revisions: gauge("kronborg_pending_revisions", "Revisions waiting for review."),
            pauses: gauge("kronborg_pauses", "Stops in force: paused agents and people, and the stop on all agent traffic."),
            model_requests: counter("kronborg_model_requests_total", "Requests to models by outcome.", &["route", "provider", "outcome"]),
            model_tokens: counter("kronborg_model_tokens_total", "Tokens used through model routes.", &["route", "provider", "kind"]),
            model_first_byte_seconds: histogram(
                "kronborg_model_first_byte_seconds",
                "Time until a provider began to answer, from the moment the request was read.",
                &["route"],
            ),
            audit_removals: counter(
                "kronborg_audit_removals_total",
                "Audit records removed for their age, and chains left whole because their oldest part did not verify.",
                &["result"],
            ),
            audit_retention_passes: counter(
                "kronborg_audit_retention_passes_total",
                "Passes over the audit records for their age on this replica, by whether one came to its end.",
                &["result"],
            ),
            approvals: counter("kronborg_approvals_total", "Approval requests by what happened to them on this replica.", &["event"]),
            approvals_waiting: gauge("kronborg_approvals_waiting", "Calls that wait for an approver."),
            approvals_held: gauge("kronborg_approvals_held", "Calls this replica holds open for an approver's decision."),
            approval_notices: counter(
                "kronborg_approval_notices_total",
                "Notices about waiting approvals, by whether they were delivered.",
                &["outcome"],
            ),
            policy_outcomes: counter(
                "kronborg_policy_outcomes_total",
                "Calls that a rule on arguments in effect held, refused or could not evaluate, by outcome.",
                &["outcome"],
            ),
            registry,
        }
    }

    pub fn render(&self) -> String {
        TextEncoder::new().encode_to_string(&self.registry.gather()).unwrap_or_default()
    }
}
