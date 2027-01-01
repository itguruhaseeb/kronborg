//! The Kronborg gateway. `main.rs` is the command line; tests drive this crate directly.

pub mod admin;
pub mod app;
pub mod audit;
pub mod auth;
pub mod call;
pub mod config;
pub mod console;
pub mod crypto;
pub mod db;
pub mod demo;
pub mod doctor;
pub mod domain;
pub mod egress;
pub mod limits;
pub mod mcp;
pub mod metrics;
pub mod mock_models;
pub mod models;
pub mod otel;
pub mod redact;
pub mod registry;
pub mod runs;
pub mod search;
pub mod show;
pub mod state;
pub mod upstream;
