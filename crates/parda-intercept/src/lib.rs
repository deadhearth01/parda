//! parda intercept: a loopback CONNECT proxy that decrypts only listed AI
//! hosts (with a locally generated root CA), passes their bodies through a
//! [`BodyTransform`], forwards them to the real server with verified TLS, and
//! tunnels every other host byte-for-byte.

pub mod ca;
mod engine_transform;
pub mod hosts;
mod live;
pub mod pac;
#[cfg(test)]
mod request_readings_tests;
mod restore;
pub mod server;
mod sites;
pub mod transform;
mod walk;
mod ws;

pub use ca::{CA_NAME, Ca, tls_provider};
pub use engine_transform::EngineTransform;
pub use hosts::HostList;
pub use pac::pac;
pub use server::{
    AgentRoute, InterceptEvent, InterceptState, Timeouts, TunnelProxy, serve, serve_with_shutdown,
    upstream_client_builder,
};
pub use transform::{BodyTransform, MessageTransform, Refusal, RequestOutcome, StreamTransform};
