//! Network configuration types and fluent builders.

pub mod builder;
pub(crate) mod host_file;
mod ip_families;
mod resolver;
mod types;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use microsandbox_types::{HttpConfig, HttpDenyResponseFormat};

pub use builder::*;
#[doc(hidden)]
pub use ip_families::IpFamilies;
pub use resolver::*;
pub use types::*;
