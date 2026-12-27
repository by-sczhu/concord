//! Client-only router build: no server-side protocol listeners are compiled in.

use std::io;
use std::sync::Arc;

use concord_common::{ClockOffset, HostResolver, Tasks};
use concord_config::listener::InboundDefs;
use concord_inbound::{ListenerId, NamedListener};
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use crate::faults::ServiceFault;

#[derive(Default)]
pub(crate) struct Carried;

impl Carried {
    pub(crate) fn retire_untaken(&self, _next: &Self) {}
}

pub(crate) struct InboundEnv<'a> {
    pub home: &'a Arc<HomeDir>,
    pub installed: &'a Carried,
    pub carried: &'a mut Carried,
    pub clock: &'a Arc<ClockOffset>,
    pub tasks: &'a Tasks,
    pub resolver: &'a Arc<dyn HostResolver>,
    pub trust: &'a Arc<TrustStore>,
}

#[derive(Default)]
pub(crate) struct Inbounds {
    pub listeners: Vec<NamedListener>,
    pub unbuilt: Vec<ServiceFault>,
}

pub(crate) fn build(defs: &InboundDefs, _env: &mut InboundEnv<'_>) -> Inbounds {
    let mut built = Inbounds::default();
    for def in &defs.listeners {
        built.unbuilt.push(ServiceFault::listener(
            &ListenerId::Named(Arc::from(def.name.as_str())),
            String::new(),
            io::ErrorKind::Unsupported,
            "server-side listeners are disabled in this build".into(),
        ));
    }
    for _ in &defs.tunnels {
        built.unbuilt.push(ServiceFault::listener(
            &ListenerId::Named(Arc::from("")),
            String::new(),
            io::ErrorKind::Unsupported,
            "server-side tunnels are disabled in this build".into(),
        ));
    }
    for skipped in &defs.skipped {
        let id = match skipped {
            concord_config::listener::SkippedListener::Named(name) => {
                ListenerId::Named(Arc::from(name.as_str()))
            }
            concord_config::listener::SkippedListener::Default(key) => ListenerId::Default(key),
        };
        built.unbuilt.push(ServiceFault::listener(
            &id,
            String::new(),
            io::ErrorKind::Unsupported,
            "server-side listeners are disabled in this build".into(),
        ));
    }
    built
}
