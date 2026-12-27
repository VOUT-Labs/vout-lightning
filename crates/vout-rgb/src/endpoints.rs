use std::sync::OnceLock;
pub use vout_domain::{RgbEndpoints, RgbNetworkEndpoints};

#[cfg(test)]
#[path = "test_endpoints.rs"]
mod test_endpoints;

#[cfg(test)]
const FIXED: Option<RgbEndpoints> = Some(test_endpoints::FIXTURE);
#[cfg(not(test))]
use crate::integration::FIXED;

static CONFIGURED: OnceLock<RgbEndpoints> = OnceLock::new();

pub fn configure_rgb_endpoints(routes: RgbEndpoints) -> Result<(), RgbEndpoints> {
    if FIXED.is_some() {
        return Err(routes);
    }
    CONFIGURED.set(routes)
}

pub fn rgb_endpoints() -> Option<&'static RgbEndpoints> {
    FIXED.as_ref().or_else(|| CONFIGURED.get())
}
