//! TUN-free build: no device, no route programming, no userspace IP stack.

use std::sync::Arc;

use concord_config::net::IpCidr;
use concord_tun::Prefix;

use crate::error::Failure;

#[derive(Debug, thiserror::Error)]
pub enum TunStartError {
    #[error("TUN is unavailable: {0}")]
    Unavailable(String),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Request(#[from] InheritedTunError),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Start(#[from] StartError),
    #[error("applying the TUN change failed")]
    Failed(#[from] Failure),
}

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum InheritedTunError {
    #[error("invalid tun address {0}")]
    Address(String),
    #[error("invalid tun dns {0}")]
    Dns(String),
}

#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
#[error("TUN is disabled in this build")]
pub struct StartError;

#[cfg(unix)]
pub struct InheritedTun {
    pub mtu: Option<u32>,
    pub address: Vec<String>,
    pub dns: Vec<String>,
    pub congestion_controller: Option<String>,
}

pub(crate) mod redirect {
    use concord_config::tun::TunConfig;

    #[derive(Debug, thiserror::Error)]
    #[error("TUN and auto-redirect are disabled in this build")]
    pub struct UnknownProvider;

    pub struct RouteSets;

    impl RouteSets {
        pub fn of(
            _tun: &TunConfig,
            _providers: Option<&crate::resources::RuleProviders>,
        ) -> Result<(), UnknownProvider> {
            Ok(())
        }
    }

    pub fn admit(tun: &TunConfig, _routing_mark: u32) -> Result<(), concord_tun::Refusal> {
        if tun.enable {
            return Err(concord_tun::Refusal);
        }
        Ok(())
    }
}

pub(crate) fn inet4_of(_fake_ip_range: Option<IpCidr>) -> Option<Prefix> {
    None
}

impl crate::Engine {
    pub fn named_tun_supported(&self) -> bool {
        false
    }

    pub async fn start_named_tun(
        self: &Arc<Self>,
        _device: Option<String>,
    ) -> Result<(), TunStartError> {
        Err(TunStartError::Unavailable(
            "TUN is disabled in this build".into(),
        ))
    }

    pub async fn disable_tun(self: &Arc<Self>) -> Result<(), Failure> {
        Ok(())
    }
}
