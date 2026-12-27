//! Mesh-free build: no Tailscale node, no user-space IP stack for peer tunnels.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use concord_common::mesh::{MeshClaims, MeshControl, MeshPing, MeshStatus, StateFile};
use concord_common::{DialEnv, Outbound, SockOpts, Tasks};
use concord_config::mesh::TailscaleMesh;
use concord_platform::Platform;
use tokio::sync::watch;

pub const SUFFIXES_FILE: &str = "suffixes";

pub fn tailscale_runtime_bytes() -> Option<u64> {
    None
}

#[derive(Clone)]
pub struct StagedToken {
    state_dir: PathBuf,
}

impl StagedToken {
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn into_spec(self, env: DialEnv, sock_opts: SockOpts) -> TailscaleSpec {
        TailscaleSpec {
            _token: self,
            _env: env,
            _sock_opts: sock_opts,
        }
    }
}

#[derive(Clone)]
pub struct TailscaleSpec {
    _token: StagedToken,
    _env: DialEnv,
    _sock_opts: SockOpts,
}

pub struct Staged {
    pub token: StagedToken,
    pub claims: Arc<dyn MeshClaims>,
    pub outbound: Arc<dyn Outbound>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitTarget {
    Running,
    Stopped,
}

#[derive(Clone)]
pub struct Inbound {
    pub ports: concord_common::mesh::InboundPorts,
    pub handler: Arc<dyn concord_common::FlowHandler>,
}

pub struct Candidate {
    pub spec: TailscaleSpec,
    pub target: CommitTarget,
    pub inbound: Inbound,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Stale;

pub enum Committed {
    Applied,
    AppliedWithFault(&'static str),
}

pub struct MeshPlan;

impl MeshPlan {
    pub fn apply(self) -> Committed {
        Committed::Applied
    }
}

pub struct Mesh {
    changes: watch::Sender<u64>,
}

impl Mesh {
    pub fn new(_platform: Arc<dyn Platform>, _tasks: Tasks) -> Arc<Mesh> {
        Arc::new(Mesh {
            changes: watch::Sender::new(0),
        })
    }

    pub async fn stage(
        self: &Arc<Self>,
        _config: &TailscaleMesh,
        _state_dir: &Path,
        _custom_root_cas: &[Vec<u8>],
        _remembered: Option<Arc<dyn StateFile>>,
    ) -> io::Result<Staged> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mesh.tailscale is disabled in this build",
        ))
    }

    pub async fn prepare(self: &Arc<Self>, _candidate: Candidate) -> Result<MeshPlan, Stale> {
        Ok(MeshPlan)
    }

    pub async fn prepare_clear(self: &Arc<Self>) -> MeshPlan {
        MeshPlan
    }

    pub async fn start_current(self: &Arc<Self>) -> Committed {
        Committed::Applied
    }

    pub fn halt(&self) {}

    pub async fn drained(&self) {}

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub fn error(&self) -> Option<String> {
        None
    }
}

#[async_trait::async_trait]
impl MeshControl for Mesh {
    async fn status(&self) -> MeshStatus {
        MeshStatus {
            state: concord_common::mesh::MeshState::Stopped,
            login: concord_common::mesh::MeshLogin::Idle,
            error: "mesh.tailscale is disabled in this build".into(),
            network: "tailscale".into(),
            own: None,
            exit_node: String::new(),
            peers: Vec::new(),
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    async fn set_exit_node(&self, _exit_node: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mesh.tailscale is disabled in this build",
        ))
    }

    async fn logout(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mesh.tailscale is disabled in this build",
        ))
    }

    async fn ping(&self, _peer: IpAddr, _deadline: tokio::time::Instant) -> io::Result<MeshPing> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mesh.tailscale is disabled in this build",
        ))
    }
}
