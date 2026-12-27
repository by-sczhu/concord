use std::sync::Arc;

use concord_common::Tasks;
use concord_tun::{StackStats, StatsSnapshot};
use tokio::sync::watch;

use super::status::Status;
use crate::apply::Applied;

pub(crate) struct TunDevice {
    status: Arc<Status>,
    stats: watch::Sender<Option<Arc<StackStats>>>,
}

impl TunDevice {
    pub(super) fn new(status: Arc<Status>, _tasks: Tasks) -> Self {
        Self {
            status,
            stats: watch::Sender::default(),
        }
    }

    pub(super) fn watch_stats(&self) -> watch::Receiver<Option<Arc<StackStats>>> {
        self.stats.subscribe()
    }

    pub(crate) async fn close(&mut self) {
        self.stats.send_replace(None);
        self.status.services.set_tun(None);
    }
}

impl super::Engine {
    pub(super) async fn reconcile_tun(&self, _tun: &mut TunDevice, _applied: &Applied) {}

    pub async fn start_inherited_tun(
        self: &Arc<Self>,
        #[cfg(unix)] _fd: std::os::fd::OwnedFd,
        _inherited: crate::InheritedTun,
    ) -> Result<(), crate::TunStartError> {
        Err(crate::TunStartError::Unavailable(
            "TUN is disabled in this build".into(),
        ))
    }

    pub async fn stop_vpn_tun(self: &Arc<Self>) {}
}
