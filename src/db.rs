//! Event persistence and querying
use crate::config::Settings;
use crate::error::{Error, Result};
use crate::event::Event;
use crate::nauthz;
use crate::notice::Notice;
use crate::payment::PaymentMessage;
use crate::repo::postgres::{PostgresPool, PostgresRepo};
use crate::repo::sqlite::SqliteRepo;
use crate::repo::NostrRepo;
use crate::server::NostrMetrics;
use futures::StreamExt;
use governor::{Quota, RateLimiter};
use log::LevelFilter;
use nostr::key::FromPkStr;
use nostr::key::Keys;
use r2d2;
use sqlx::pool::PoolOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, trace, warn};

pub type SqlitePool = r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>;
pub type PooledConnection = r2d2::PooledConnection<r2d2_sqlite::SqliteConnectionManager>;

/// Events submitted from a client, with a return channel for notices
pub struct SubmittedEvent {
    pub event: Event,
    pub notice_tx: tokio::sync::mpsc::Sender<Notice>,
    pub source_ip: String,
    pub origin: Option<String>,
    pub user_agent: Option<String>,
    pub auth_pubkey: Option<Vec<u8>>,
    /// Place of this event among the events of its connection that wait
    /// for their OK; released when the event is answered.
    pub inflight: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// Database file
pub const DB_FILE: &str = "nostr.db";

/// Build repo
/// # Panics
///
/// Will panic if the pool could not be created.
pub async fn build_repo(settings: &Settings, metrics: NostrMetrics) -> Arc<dyn NostrRepo> {
    match settings.database.engine.as_str() {
        "sqlite" => Arc::new(build_sqlite_pool(settings, metrics).await),
        "postgres" => Arc::new(build_postgres_pool(settings, metrics).await),
        _ => panic!("Unknown database engine"),
    }
}

async fn build_sqlite_pool(settings: &Settings, metrics: NostrMetrics) -> SqliteRepo {
    let repo = SqliteRepo::new(settings, metrics);
    repo.start().await.ok();
    repo.migrate_up().await.ok();
    repo
}

async fn build_postgres_pool(settings: &Settings, metrics: NostrMetrics) -> PostgresRepo {
    let options: PgConnectOptions = settings.database.connection.as_str().parse().unwrap();
    let options = options
        .log_statements(LevelFilter::Debug)
        .log_slow_statements(LevelFilter::Warn, Duration::from_secs(60));

    let pool: PostgresPool = PoolOptions::new()
        .max_connections(settings.database.max_conn)
        .min_connections(settings.database.min_conn)
        .idle_timeout(Duration::from_secs(60))
        .connect_with(options)
        .await
        .unwrap();

    let write_pool: PostgresPool = match &settings.database.connection_write {
        Some(cfg_write) => {
            let options_write: PgConnectOptions = cfg_write.as_str().parse().unwrap();
            let options_write = options_write
                .log_statements(LevelFilter::Debug)
                .log_slow_statements(LevelFilter::Warn, Duration::from_secs(60));

            PoolOptions::new()
                .max_connections(settings.database.max_conn)
                .min_connections(settings.database.min_conn)
                .idle_timeout(Duration::from_secs(60))
                .connect_with(options_write)
                .await
                .unwrap()
        }
        None => pool.clone(),
    };

    let repo = PostgresRepo::new(pool, write_pool, metrics);

    // Panic on migration failure
    let version = repo.migrate_up().await.unwrap();
    info!("Postgres migration completed, at v{}", version);
    // startup scheduled tasks
    repo.start().await.ok();
    repo
}

/// Relay-wide rate limiter for events (no per-key state).
type EventLimiter = RateLimiter<
    governor::state::NotKeyed,
    governor::state::InMemoryState,
    governor::clock::QuantaClock,
>;

/// Builds a limiter of `rps` events per second, averaged over one minute.
fn per_sec_limiter(rps: Option<u32>, what: &str) -> Option<EventLimiter> {
    let rps = rps.filter(|r| *r > 0)?;
    info!("Enabling rate limits for {} ({}/sec)", what, rps);
    let quota = core::num::NonZeroU32::new(rps.saturating_mul(60))?;
    Some(RateLimiter::direct(Quota::per_minute(quota)))
}

/// Logs a rate-limit refusal at most once every 10 seconds.
struct LimitLog {
    last: Option<Instant>,
}

impl LimitLog {
    fn refused(&mut self, what: &str) {
        if self
            .last
            .is_none_or(|t| t.elapsed() > Duration::from_secs(10))
        {
            warn!(
                "rate limit reached for {}: events refused with rate-limited (suppressing future messages for 10 seconds)",
                what
            );
            self.last = Some(Instant::now());
        }
    }
}

/// An event that passed the admission checks.
struct Admitted {
    subm: SubmittedEvent,
    /// Balance of a paying author, to be charged after the write.
    user_balance: Option<u64>,
}

/// Checks done before an event is stored or broadcast: kind lists, author
/// whitelist or payment, NIP-05 and GRPC admission. Several events are
/// checked at the same time; none of these checks depends on the event
/// before.
struct Admission {
    repo: Arc<dyn NostrRepo>,
    settings: Settings,
    payment_tx: tokio::sync::broadcast::Sender<PaymentMessage>,
    grpc: Option<nauthz::EventAuthzService>,
}

impl Admission {
    /// Returns the event if it may go on; otherwise sends the refusal to the
    /// client and returns `None`.
    async fn admit(&self, subm: SubmittedEvent) -> Option<Admitted> {
        let settings = &self.settings;
        let event = &subm.event;
        let notice_tx = &subm.notice_tx;
        let refuse = |notice: Notice| {
            notice_tx.try_send(notice).ok();
            None
        };

        // Check that event kind isn't blacklisted
        if let Some(event_kind_blacklist) = &settings.limits.event_kind_blacklist {
            if event_kind_blacklist.contains(&event.kind) {
                debug!(
                    "rejecting event: {}, blacklisted kind: {}",
                    &event.get_event_id_prefix(),
                    &event.kind
                );
                return refuse(Notice::blocked(
                    event.id.clone(),
                    "event kind is blocked by relay",
                ));
            }
        }

        // Check that event kind isn't allowlisted
        if let Some(event_kind_allowlist) = &settings.limits.event_kind_allowlist {
            if !event_kind_allowlist.contains(&event.kind) {
                debug!(
                    "rejecting event: {}, allowlist kind: {}",
                    &event.get_event_id_prefix(),
                    &event.kind
                );
                return refuse(Notice::blocked(
                    event.id.clone(),
                    "event kind is blocked by relay",
                ));
            }
        }

        // Set to none until balance is got from db
        // Will stay none if user in whitelisted and does not have to pay to post
        // When pay to relay is enabled the whitelist is not a list of who can post
        // It is a list of who can post for free
        let whitelist = &settings.authorization.pubkey_whitelist;
        let mut user_balance: Option<u64> = None;
        if !settings.pay_to_relay.enabled {
            // check if this event is authorized.
            if let Some(allowed_addrs) = whitelist {
                // TODO: incorporate delegated pubkeys
                // if the event address is not in allowed_addrs.
                if !allowed_addrs.contains(&event.pubkey) {
                    debug!(
                        "rejecting event: {}, unauthorized author",
                        event.get_event_id_prefix()
                    );
                    return refuse(Notice::blocked(
                        event.id.clone(),
                        "pubkey is not allowed to publish to this relay",
                    ));
                }
            }
        } else if !whitelist
            .as_ref()
            .is_some_and(|w| w.contains(&event.pubkey))
        {
            // If the user is on whitelist there is no need to check if the
            // user is admitted or has balance to post
            let Ok(key) = Keys::from_pk_str(&event.pubkey) else {
                return refuse(Notice::invalid(event.id.clone(), "bad pubkey"));
            };
            match self.repo.get_account_balance(&key).await {
                Ok((user_admitted, balance)) => {
                    // Checks to make sure user is admitted
                    if !user_admitted {
                        debug!("user: {}, is not admitted", &event.pubkey);

                        // If the user is in DB but not admitted
                        // Send meeage to payment thread to check if outstanding invoice has been paid
                        self.payment_tx
                            .send(PaymentMessage::CheckAccount(event.pubkey.clone()))
                            .ok();
                        return refuse(Notice::blocked(event.id.clone(), "User is not admitted"));
                    }

                    // Checks that user has enough balance to post
                    // TODO: this should send an invoice to user to top up
                    if balance < settings.pay_to_relay.cost_per_event {
                        debug!("user: {}, does not have a balance", &event.pubkey,);
                        return refuse(Notice::blocked(event.id.clone(), "Insufficient balance"));
                    }
                    user_balance = Some(balance);
                    debug!("User balance: {:?}", user_balance);
                }
                Err(
                    Error::SqlError(rusqlite::Error::QueryReturnedNoRows)
                    | Error::SqlxError(sqlx::Error::RowNotFound),
                ) => {
                    // User does not exist
                    info!("Unregistered user");
                    if settings.pay_to_relay.sign_ups && settings.pay_to_relay.direct_message {
                        self.payment_tx
                            .send(PaymentMessage::NewAccount(event.pubkey.clone()))
                            .ok();
                    }
                    return refuse(Notice::error(event.id.clone(), "Pubkey not registered"));
                }
                Err(err) => {
                    warn!("Error checking admission status: {:?}", err);
                    let msg = "relay experienced an error checking your admission status";
                    return refuse(Notice::error(event.id.clone(), msg));
                }
            }
        }

        // get a validation result for use in verification and GPRC
        let validation = if settings.verified_users.is_active() {
            Some(self.repo.get_latest_user_verification(&event.pubkey).await)
        } else {
            None
        };

        // check for  NIP-05 verification
        if settings.verified_users.is_enabled() {
            match validation.as_ref() {
                None => {}
                Some(Ok(uv)) => {
                    if uv.is_valid(&settings.verified_users) {
                        info!(
                            "new event from verified author ({:?},{:?})",
                            uv.name.to_string(),
                            event.get_author_prefix()
                        );
                    } else {
                        info!(
                            "rejecting event, author ({:?} / {:?}) verification invalid (expired/wrong domain)",
                            uv.name.to_string(),
                            event.get_author_prefix()
                        );
                        return refuse(Notice::blocked(
                            event.id.clone(),
                            "NIP-05 verification is no longer valid (expired/wrong domain)",
                        ));
                    }
                }
                Some(Err(
                    Error::SqlError(rusqlite::Error::QueryReturnedNoRows)
                    | Error::SqlxError(sqlx::Error::RowNotFound),
                )) => {
                    debug!(
                        "no verification records found for pubkey: {:?}",
                        event.get_author_prefix()
                    );
                    return refuse(Notice::blocked(
                        event.id.clone(),
                        "NIP-05 verification needed to publish events",
                    ));
                }
                Some(Err(e)) => {
                    // The client gets an answer: before, the event was
                    // dropped without any OK.
                    warn!("checking nip05 verification status failed: {:?}", e);
                    return refuse(Notice::error(
                        event.id.clone(),
                        "relay experienced an error checking your NIP-05 verification",
                    ));
                }
            }
        }

        // nip05 address
        let nip05_address: Option<crate::nip05::Nip05Name> =
            validation.and_then(|x| x.ok().map(|y| y.name));

        // GRPC check
        if let Some(c) = &self.grpc {
            trace!("checking if grpc permits");
            let grpc_start = Instant::now();
            let decision_res = c
                .admit_event(
                    event,
                    &subm.source_ip,
                    subm.origin.clone(),
                    subm.user_agent.clone(),
                    nip05_address,
                    subm.auth_pubkey.clone(),
                )
                .await;
            match decision_res {
                Ok(decision) => {
                    if !decision.permitted() {
                        // GPRC returned a decision to reject this event
                        info!(
                            "GRPC rejected event: {:?} (kind: {}) from: {:?} in: {:?} (IP: {:?})",
                            event.get_event_id_prefix(),
                            event.kind,
                            event.get_author_prefix(),
                            grpc_start.elapsed(),
                            subm.source_ip
                        );
                        return refuse(Notice::blocked(
                            event.id.clone(),
                            &decision.message().unwrap_or_default(),
                        ));
                    }
                }
                Err(e) => {
                    // As before: an admission server that fails or does not
                    // answer in time does not block the relay.
                    warn!(
                        "GRPC server error (event permitted) after {:?}: {:?}",
                        grpc_start.elapsed(),
                        e
                    );
                }
            }
        }

        Some(Admitted { subm, user_balance })
    }
}

/// True if the event can skip the ordered store stage: an ephemeral event
/// that does not belong to a NIP-29 group. A group event must see the group
/// state left by the events before it.
fn fast_ephemeral(event: &Event) -> bool {
    event.is_ephemeral() && !event.tags.iter().any(|t| t.len() >= 2 && t[0] == "h")
}

/// Broadcasts an ephemeral event (never stored) and answers OK, or refuses
/// it if the ephemeral limit is reached.
fn publish_ephemeral(
    subm: &SubmittedEvent,
    limiter: Option<&EventLimiter>,
    limit_log: &mut LimitLog,
    bcast_tx: &tokio::sync::broadcast::Sender<Event>,
    metrics: &NostrMetrics,
) {
    let event = &subm.event;
    if let Some(lim) = limiter {
        // Fairness under flood: keys the relay has known for a while still pass.
        if lim.check().is_err() && !crate::flood::is_known(&event.pubkey) {
            limit_log.refused("ephemeral events");
            metrics
                .rate_limited
                .with_label_values(&["ephemeral_limit"])
                .inc();
            subm.notice_tx
                .try_send(Notice::rate_limited(
                    event.id.clone(),
                    "relay ephemeral event limit reached, try again later",
                ))
                .ok();
            return;
        }
    }
    let start = Instant::now();
    bcast_tx.send(event.clone()).ok();
    debug!(
        "published ephemeral event: {:?} from: {:?} in: {:?}",
        event.get_event_id_prefix(),
        event.get_author_prefix(),
        start.elapsed()
    );
    subm.notice_tx
        .try_send(Notice::saved(event.id.clone()))
        .ok();
}

/// Spawn a database writer that persists events to the `SQLite` store.
///
/// Two stages. The admission stage checks several events at the same time
/// and keeps their order; ephemeral events outside NIP-29 groups are
/// broadcast at its end, without waiting for the disk. The store stage
/// takes the other events one by one, in order: NIP-29 check, write,
/// broadcast. No stage sleeps: an event over a limit gets an explicit
/// `rate-limited:` answer (NIP-01).
#[allow(clippy::too_many_arguments)]
pub async fn db_writer(
    repo: Arc<dyn NostrRepo>,
    settings: Settings,
    event_rx: tokio::sync::mpsc::Receiver<SubmittedEvent>,
    bcast_tx: tokio::sync::broadcast::Sender<Event>,
    metadata_tx: tokio::sync::broadcast::Sender<Event>,
    payment_tx: tokio::sync::broadcast::Sender<PaymentMessage>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
    metrics: NostrMetrics,
) -> Result<()> {
    debug!("Pay to relay: {}", settings.pay_to_relay.enabled);

    // create a client if GRPC is enabled.
    // Check with externalized event admitter service, if one is defined.
    let grpc = match &settings.grpc.event_admission_server {
        Some(svr) => nauthz::EventAuthzService::connect(
            svr,
            Duration::from_millis(settings.grpc.admission_timeout_ms.max(1)),
        ),
        None => None,
    };
    let ephemeral_lim = Arc::new(per_sec_limiter(
        settings.limits.ephemeral_messages_per_sec,
        "ephemeral events",
    ));
    let admission = Arc::new(Admission {
        repo: repo.clone(),
        settings: settings.clone(),
        payment_tx,
        grpc,
    });

    // admitted events, in order, for the store stage
    let (store_tx, store_rx) =
        tokio::sync::mpsc::channel::<Admitted>(settings.limits.event_persist_buffer.max(1));
    let store = tokio::task::spawn(store_events(
        repo,
        settings.clone(),
        store_rx,
        bcast_tx.clone(),
        metadata_tx,
        ephemeral_lim.clone(),
        metrics.clone(),
    ));

    let concurrency = settings.limits.admission_concurrency.max(1);
    let admitted = futures::stream::unfold(event_rx, |mut rx| async move {
        rx.recv().await.map(|e| (e, rx))
    })
    .map(|subm| {
        let admission = admission.clone();
        async move { admission.admit(subm).await }
    })
    .buffered(concurrency);
    futures::pin_mut!(admitted);

    let mut limit_log = LimitLog { last: None };
    loop {
        tokio::select! {
            _ = shutdown.recv() => {
                info!("shutting down database writer");
                break;
            }
            next = admitted.next() => {
                // if the channel has closed, we will never get work
                let Some(next) = next else { break };
                let Some(adm) = next else { continue };
                if fast_ephemeral(&adm.subm.event) {
                    publish_ephemeral(
                        &adm.subm,
                        ephemeral_lim.as_ref().as_ref(),
                        &mut limit_log,
                        &bcast_tx,
                        &metrics,
                    );
                } else if store_tx.send(adm).await.is_err() {
                    break;
                }
            }
        }
    }
    drop(store_tx);
    store.await.ok();
    info!("database connection closed");
    Ok(())
}

/// Store stage: takes admitted events one by one, in order.
async fn store_events(
    repo: Arc<dyn NostrRepo>,
    settings: Settings,
    mut store_rx: tokio::sync::mpsc::Receiver<Admitted>,
    bcast_tx: tokio::sync::broadcast::Sender<Event>,
    metadata_tx: tokio::sync::broadcast::Sender<Event>,
    ephemeral_lim: Arc<Option<EventLimiter>>,
    metrics: NostrMetrics,
) {
    let nip05_active = settings.verified_users.is_active();
    let pay_to_relay_enabled = settings.pay_to_relay.enabled;
    let cost_per_event = settings.pay_to_relay.cost_per_event;
    let write_lim = per_sec_limiter(settings.limits.messages_per_sec, "event creation");
    let mut write_log = LimitLog { last: None };
    let mut ephemeral_log = LimitLog { last: None };

    while let Some(Admitted { subm, user_balance }) = store_rx.recv().await {
        let event = &subm.event;
        let notice_tx = &subm.notice_tx;

        // NIP-29 groups: refuse events that the group rules do not allow.
        if let Err(msg) = crate::nip29::check(event) {
            debug!(
                "rejecting event: {}, nip29: {}",
                &event.get_event_id_prefix(),
                msg
            );
            notice_tx
                .try_send(crate::nip29::refusal(event.id.clone(), &msg))
                .ok();
            continue;
        }

        // ephemeral events of a NIP-29 group: never stored
        if event.is_ephemeral() {
            publish_ephemeral(
                &subm,
                ephemeral_lim.as_ref().as_ref(),
                &mut ephemeral_log,
                &bcast_tx,
                &metrics,
            );
            continue;
        }

        // Limit of stored events: refuse at once, never sleep.
        if let Some(lim) = &write_lim {
            // Fairness under flood: keys the relay has known for a while still pass.
            if lim.check().is_err() && !crate::flood::is_known(&event.pubkey) {
                write_log.refused("event creation");
                metrics
                    .rate_limited
                    .with_label_values(&["write_limit"])
                    .inc();
                notice_tx
                    .try_send(Notice::rate_limited(
                        event.id.clone(),
                        "relay write limit reached, try again later",
                    ))
                    .ok();
                continue;
            }
        }

        // send any metadata events to the NIP-05 verifier
        if nip05_active && event.is_kind_metadata() {
            // we are sending this prior to even deciding if we
            // persist it.  this allows the nip05 module to
            // inspect it, update if necessary, or persist a new
            // event and broadcast it itself.
            metadata_tx.send(event.clone()).ok();
        }

        // TODO: cache recent list of authors to remove a DB call.
        let start = Instant::now();
        match repo.write_event(event).await {
            Ok(0) => {
                trace!("ignoring duplicate or deleted event");
                notice_tx.try_send(Notice::duplicate(event.id.clone())).ok();
            }
            Ok(_) => {
                info!(
                    "persisted event: {:?} (kind: {}) from: {:?} in: {:?} (IP: {:?})",
                    event.get_event_id_prefix(),
                    event.kind,
                    event.get_author_prefix(),
                    start.elapsed(),
                    subm.source_ip,
                );
                // send this out to all clients
                bcast_tx.send(event.clone()).ok();
                // NIP-29: update the group state and publish it.
                if crate::nip29::active() {
                    crate::nip29::after_write(event, &repo, &bcast_tx).await;
                }
                notice_tx.try_send(Notice::saved(event.id.clone())).ok();
                // If pay to relay is diabaled or the cost per event is 0
                // No need to update user balance
                // If the user balance is some, user was not on whitelist
                // Their balance should be reduced by the cost per event
                if pay_to_relay_enabled && cost_per_event > 0 && user_balance.is_some() {
                    // An error here must not stop the writer: before, it
                    // ended the task and the relay stored nothing more.
                    let charged = match Keys::from_pk_str(&event.pubkey) {
                        Ok(pubkey) => repo
                            .update_account_balance(&pubkey, false, cost_per_event)
                            .await
                            .map_err(|e| format!("{e:?}")),
                        Err(e) => Err(format!("{e:?}")),
                    };
                    if let Err(e) = charged {
                        warn!("could not charge {}: {}", event.get_author_prefix(), e);
                    }
                }
            }
            Err(err) => {
                warn!("event insert failed: {:?}", err);
                let msg = "relay experienced an error trying to publish the latest event";
                notice_tx
                    .try_send(Notice::error(event.id.clone(), msg))
                    .ok();
            }
        }
    }
}

/// Serialized event associated with a specific subscription request.
#[derive(PartialEq, Eq, Debug, Clone)]
pub struct QueryResult {
    /// Subscription identifier
    pub sub_id: String,
    /// Serialized event
    pub event: String,
    /// When the relay received the event (seconds since 1970), if known.
    pub first_seen: Option<u64>,
}
