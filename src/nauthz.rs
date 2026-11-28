use crate::error::{Error, Result};
use crate::{event::Event, nip05::Nip05Name};
use nauthz_grpc::authorization_client::AuthorizationClient;
use nauthz_grpc::event::TagEntry;
use nauthz_grpc::{Decision, Event as GrpcEvent, EventReply, EventRequest};
use std::time::Duration;
use tracing::{info, warn};

pub mod nauthz_grpc {
    tonic::include_proto!("nauthz");
}

// A decision for the DB to act upon
pub trait AuthzDecision: Send + Sync {
    fn permitted(&self) -> bool;
    fn message(&self) -> Option<String>;
}

impl AuthzDecision for EventReply {
    fn permitted(&self) -> bool {
        self.decision == Decision::Permit as i32
    }
    fn message(&self) -> Option<String> {
        self.message.clone()
    }
}

// A connection to an event admission GRPC server.
// The channel connects lazily and reconnects by itself; clones share it, so
// several admissions can run at the same time.
#[derive(Clone)]
pub struct EventAuthzService {
    conn: AuthorizationClient<tonic::transport::Channel>,
    timeout: Duration,
}

// conversion of Nip05Names into GRPC type
impl std::convert::From<Nip05Name> for nauthz_grpc::event_request::Nip05Name {
    fn from(value: Nip05Name) -> Self {
        nauthz_grpc::event_request::Nip05Name {
            local: value.local.clone(),
            domain: value.domain,
        }
    }
}

// conversion of event tags into gprc struct
fn tags_to_protobuf(tags: &[Vec<String>]) -> Vec<TagEntry> {
    tags.iter()
        .map(|x| TagEntry { values: x.clone() })
        .collect()
}

impl EventAuthzService {
    /// Prepares a connection to the admission server. Nothing is sent before
    /// the first event; a server that is down is retried at each event.
    pub fn connect(server_addr: &str, timeout: Duration) -> Option<EventAuthzService> {
        let endpoint = tonic::transport::Endpoint::from_shared(server_addr.to_string())
            .map_err(|e| warn!("invalid nostr authz GRPC server address: {:?}", e))
            .ok()?
            .connect_timeout(timeout)
            .timeout(timeout);
        info!(
            "nostr authorization GRPC server: {} (timeout {:?})",
            server_addr, timeout
        );
        Some(EventAuthzService {
            conn: AuthorizationClient::new(endpoint.connect_lazy()),
            timeout,
        })
    }

    pub async fn admit_event(
        &self,
        event: &Event,
        ip: &str,
        origin: Option<String>,
        user_agent: Option<String>,
        nip05: Option<Nip05Name>,
        auth_pubkey: Option<Vec<u8>>,
    ) -> Result<Box<dyn AuthzDecision>> {
        let id_blob = hex::decode(&event.id)?;
        let pubkey_blob = hex::decode(&event.pubkey)?;
        let sig_blob = hex::decode(&event.sig)?;
        let gevent = GrpcEvent {
            id: id_blob,
            pubkey: pubkey_blob,
            sig: sig_blob,
            created_at: event.created_at,
            kind: event.kind,
            content: event.content.clone(),
            tags: tags_to_protobuf(&event.tags),
        };
        let request = EventRequest {
            event: Some(gevent),
            ip_addr: Some(ip.to_string()),
            origin,
            user_agent,
            auth_pubkey,
            nip05: nip05.map(nauthz_grpc::event_request::Nip05Name::from),
        };
        // The channel clones are cheap and share the same connection.
        let mut c = self.conn.clone();
        let svr_res = tokio::time::timeout(self.timeout, c.event_admit(request))
            .await
            .map_err(|_| Error::AuthzError)??;
        let reply = svr_res.into_inner();
        Ok(Box::new(reply))
    }
}
