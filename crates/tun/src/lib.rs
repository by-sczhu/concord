#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[cfg(feature = "stub")]
mod stub;
#[cfg(feature = "stub")]
pub use stub::*;

#[cfg(not(feature = "stub"))]
mod device;
#[cfg(not(feature = "stub"))]
mod dns;
#[cfg(not(feature = "stub"))]
mod options;
#[cfg(all(not(feature = "stub"), any(target_os = "linux", target_os = "android")))]
mod reactor;
#[cfg(not(feature = "stub"))]
mod redirect;
#[cfg(not(feature = "stub"))]
mod route;
#[cfg(not(feature = "stub"))]
mod runner;
#[cfg(not(feature = "stub"))]
mod stack;
#[cfg(all(not(feature = "stub"), linux_host))]
mod vnet;
#[cfg(all(not(feature = "stub"), windows))]
mod wintun;

#[cfg(all(not(feature = "stub"), any(test, feature = "testing")))]
#[doc(hidden)]
pub mod testing;

#[cfg(not(feature = "stub"))]
pub use device::{Device, TunDevice};
#[cfg(not(feature = "stub"))]
pub use dns::{DnsHijack, DnsMatcher, DnsRuleError};
#[cfg(not(feature = "stub"))]
pub use options::{IdRange, Prefix, StackLimits, TcpBufferCeilings, TunOptions};
#[cfg(not(feature = "stub"))]
pub use redirect::{
    AUTO_REDIRECT, AddressSets, Backend, Marks, REDIRECT_OFF, Redirect, RedirectOptions, Refusal,
    redirect_backend, remove_stale_redirect, settle,
};
#[cfg(not(feature = "stub"))]
pub use runner::{
    DeviceSource, Finished, SelfExclusion, StackExit, StartError, StartStep, Starting, TunDeps,
    TunRunner,
};
#[cfg(not(feature = "stub"))]
pub use stack::{
    Congestion, DnsConfig, FlowSink, HandlerSink, StackOptions, StackStats, StatsSnapshot, Verdict,
};

/// Releases cached TCP chunk buffers held by all live TUN stacks back to the allocator.
#[cfg(not(feature = "stub"))]
pub fn trim_pools() {
    concord_netstack::ChunkPool::trim_all();
}
