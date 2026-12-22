//! Host networking implementation linked into the `msb` runtime.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub(crate) mod addr;
pub mod dns;
pub mod extensions;
mod host_proxy;
pub mod http_deny;
pub mod icmp;
pub mod intercept;
pub mod netstack;
pub mod network;
pub(crate) mod policy;
pub mod ports;
pub mod refusal;
pub(crate) mod secrets;
pub mod tcp;
pub mod tls;
pub mod udp;
