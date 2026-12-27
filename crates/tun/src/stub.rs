//! TUN-free build: the types the engine's API views use, with no device or userspace IP stack.

use std::num::{NonZeroU32, NonZeroUsize};

pub const AUTO_REDIRECT: bool = false;
pub const REDIRECT_OFF: &str = "TUN and auto-redirect are disabled in this build";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prefix;

#[derive(Debug, thiserror::Error)]
#[error("TUN is disabled in this build")]
pub struct Refusal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpBufferCeilings {
    pub receive: NonZeroU32,
    pub send: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackLimits {
    pub tcp_flows: Option<NonZeroUsize>,
    pub udp_flows: Option<NonZeroUsize>,
    pub tcp_buffers: Option<TcpBufferCeilings>,
    pub pool_chunks: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Congestion {
    #[default]
    Cubic,
}

impl Congestion {
    pub const NAMES: &'static [&'static str] = &[];

    pub fn parse(_name: &str) -> (Self, bool) {
        (Self::Cubic, false)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub rx_packets: u64,
    pub rx_dropped: u64,
    pub tcp_active: usize,
    pub tcp_accepted: u64,
    pub tcp_refused: u64,
    pub udp_packets: u64,
    pub udp_replies: u64,
    pub udp_oversize: u64,
    pub udp_sessions: usize,
    pub dns_hijacked: u64,
    pub icmp_echo: u64,
    pub tx_errors: u64,
}

#[derive(Default)]
pub struct StackStats;

impl StackStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot::default()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TunDevice;

impl TunDevice {
    pub const OFFLOADS: bool = false;
}

#[derive(Debug, thiserror::Error)]
#[error("TUN is disabled in this build")]
pub struct StartError;

pub async fn remove_stale_redirect() {}

pub fn trim_pools() {}
