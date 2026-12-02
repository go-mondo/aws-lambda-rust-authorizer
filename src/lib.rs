//! AWS Lambda Rust authorizers for Mondo Identity.
//!
//! See [`rest_api`] for the API Gateway REST API token authorizer, [`logging`] for structured
//! Lambda logging, and, with the `sts` feature, `credentials` for tenant-scoped credentials for the
//! integrations.

#[cfg(feature = "sts")]
pub mod credentials;
pub mod logging;
pub mod rest_api;
