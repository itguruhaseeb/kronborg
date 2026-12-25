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
            calls: counter("toolgantry_tool_calls_total", "Tool calls by outcome.", &["server", "service", "tool", "outcome"]),
            call_seconds: histogram("toolgantry_tool_call_seconds", "Tool call time, including the upstream.", &["server"]),
            upstream_seconds: histogram("toolgantry_upstream_seconds", "Time spent waiting for upstreams.", &["service"]),
            requests: counter("toolgantry_mcp_requests_total", "MCP requests.", &["method", "era", "status"]),
            auth_failures: counter("toolgantry_auth_failures_total", "Rejected credentials.", &["plane"]),
            redactions: counter("toolgantry_redactions_total", "Values masked in responses.", &["class"]),
            config_epoch: gauge("toolgantry_config_epoch", "Configuration version this replica serves."),
            config_age: gauge("toolgantry_config_age_seconds", "Seconds since this replica last confirmed its configuration."),
            pending_revisions: gauge("toolgantry_pending_revisions", "Revisions waiting for review."),
            registry,
        }
    }

    pub fn render(&self) -> String {
        TextEncoder::new().encode_to_string(&self.registry.gather()).unwrap_or_default()
    }
}
