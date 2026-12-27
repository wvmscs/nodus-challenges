//! Configuration file and settings management
use crate::payment::Processor;
use config::{Config, ConfigError, File};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[allow(unused)]
pub struct Info {
    pub relay_url: Option<String>,
    /// Other addresses of the same relay (another name behind the HTTPS front). NIP-42
    /// accepts an AUTH for any of them; NIP-11 gives the one the client asked for.
    #[serde(default)]
    pub relay_aliases: Option<Vec<String>>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub pubkey: Option<String>,
    pub contact: Option<String>,
    pub favicon: Option<String>,
    pub relay_icon: Option<String>,
    pub relay_page: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Database {
    pub data_directory: String,
    pub engine: String,
    pub in_memory: bool,
    pub min_conn: u32,
    pub max_conn: u32,
    pub connection: String,
    pub connection_write: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Grpc {
    pub event_admission_server: Option<String>,
    pub restricts_write: bool,
    pub admission_timeout_ms: u64, // Longest wait for one admission verdict; past it, the event is admitted, as on a server error
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Network {
    pub port: u16,
    /// With `port`, where the relay listens when `listen` is not set: an IP address
    /// (IPv6 with or without brackets) or a host name; empty: every interface, IPv6
    /// first, then IPv4.
    pub address: String,
    /// Where the relay listens, as the administrator chooses (syntax of `b2-listen`,
    /// several separated by commas): `[2001:db8::1]:8080`, `192.0.2.1:8080`,
    /// `host:8080`, `:8080` (every interface, IPv6 first), `iface:eth0:8080`,
    /// `unix:/run/relay.sock` (`?mode=660`). Replaces `address` and `port`. The
    /// environment variable `RELAY_LISTEN` replaces it. SIGHUP applies a change at once.
    #[serde(default)]
    pub listen: Option<String>,
    /// Where the relay gives its metrics (`/metrics`, Prometheus text), same syntax as
    /// `listen`. Not set: no metrics. The environment variable `RELAY_METRICS_LISTEN`
    /// replaces it. SIGHUP applies a change at once.
    #[serde(default)]
    pub metrics_listen: Option<String>,
    pub remote_ip_header: Option<String>, // retrieve client IP from this HTTP header if present
    /// Addresses of the HTTPS front, comma-separated (IPv4 or IPv6); only from them is
    /// `remote_ip_header` read. `*` or not set: from any address.
    #[serde(default)]
    pub trusted_proxy: Option<String>,
    pub ping_interval_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Options {
    pub reject_future_seconds: Option<usize>, // if defined, reject any events with a timestamp more than X seconds in the future
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Retention {
    // TODO: implement
    pub max_events: Option<usize>,                // max events
    pub max_bytes: Option<usize>,                 // max size
    pub persist_days: Option<usize>,              // oldest message
    pub whitelist_addresses: Option<Vec<String>>, // whitelisted addresses (never delete)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Limits {
    pub messages_per_sec: Option<u32>, // Limit stored events per second, relay-wide (averaged over 1 minute); excess events are refused with "rate-limited:"
    pub ephemeral_messages_per_sec: Option<u32>, // Limit ephemeral events (never stored) per second, relay-wide (averaged over 1 minute)
    pub max_inflight_events_per_conn: usize, // Events of one connection waiting for their OK; past it, new events are refused with "rate-limited:"
    pub admission_concurrency: usize, // Events checked at the same time (NIP-05, payment, GRPC admission)
    pub subscriptions_per_min: Option<u32>, // Artificially slow down request (db query) creation to prevent abuse (averaged over 1 minute)
    pub db_conns_per_client: Option<u32>, // How many concurrent database queries (not subscriptions) may a client have?
    pub max_blocking_threads: usize,
    pub max_event_bytes: Option<usize>, // Maximum size of an EVENT message
    pub max_ws_message_bytes: Option<usize>,
    pub max_ws_frame_bytes: Option<usize>,
    pub broadcast_buffer: usize, // events to buffer for subscribers (prevents slow readers from consuming memory)
    pub event_persist_buffer: usize, // events to buffer for admission and database commits; when it is full, new events are refused with "rate-limited:"
    pub event_kind_blacklist: Option<Vec<u64>>,
    pub event_kind_allowlist: Option<Vec<u64>>,
    pub limit_scrapers: bool,
    pub max_subscriptions: Option<usize>, // Maximum number of subscriptions that may be active on a single websocket connection to this relay
    pub max_subid_length: Option<usize>,  // Maximum length of subscription id as a string
    pub max_limit: Option<usize>,         // Clamps each filter's limit value to this number
    pub max_event_tags: Option<usize>, // Maximum number of elements in the tags list of any event
    pub max_content_length: Option<usize>, // Maximum number of characters in the content field of any event
    pub min_pow_difficulty: Option<usize>, // Minimum PoW difficulty required for new events (NIP-13)
    pub auth_required: Option<bool>, // If true, requires NIP-42 authentication before a new connection may perform any other action
    pub payment_required: Option<bool>, // If true, requires payment before a new connection may perform any action
    pub restricted_writes: Option<bool>, // If true, advertises that conditions must be fulfilled to accept events
    pub created_at_lower_limit: Option<usize>, // Maximum number of seconds in the past an event's created_at may be
    pub created_at_upper_limit: Option<usize>, // Maximum number of seconds in the future an event's created_at may be
    pub default_limit: Option<usize>, // Maximum events returned if a filter does not specify a limit
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Authorization {
    pub pubkey_whitelist: Option<Vec<String>>, // If present, only allow these pubkeys to publish events
    pub nip42_auth: bool,                      // if true enables NIP-42 authentication
    pub nip42_dms: bool, // if true send DMs only to their authenticated recipients
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct PayToRelay {
    pub enabled: bool,
    pub admission_cost: u64, // Cost to have pubkey whitelisted
    pub cost_per_event: u64, // Cost author to pay per event
    pub node_url: String,
    pub api_secret: String,
    pub terms_message: String,
    pub sign_ups: bool,       // allow new users to sign up to relay
    pub direct_message: bool, // Send direct message to user with invoice and terms
    pub secret_key: Option<String>,
    pub processor: Processor,
    pub rune_path: Option<String>, // To access clightning API
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Diagnostics {
    pub tracing: bool, // enables tokio console-subscriber
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum VerifiedUsersMode {
    Enabled,
    Passive,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct VerifiedUsers {
    pub mode: VerifiedUsersMode, // Mode of operation: "enabled" (enforce) or "passive" (check only). If none, this is simply disabled.
    pub domain_whitelist: Option<Vec<String>>, // If present, only allow verified users from these domains can publish events
    pub domain_blacklist: Option<Vec<String>>, // If present, allow all verified users from any domain except these
    pub verify_expiration: Option<String>, // how long a verification is cached for before no longer being used
    pub verify_update_frequency: Option<String>, // how often to attempt to update verification
    pub verify_expiration_duration: Option<Duration>, // internal result of parsing verify_expiration
    pub verify_update_frequency_duration: Option<Duration>, // internal result of parsing verify_update_frequency
    pub max_consecutive_failures: usize, // maximum number of verification failures in a row, before ceasing future checks
}

impl VerifiedUsers {
    pub fn init(&mut self) {
        self.verify_expiration_duration = self.verify_expiration_duration();
        self.verify_update_frequency_duration = self.verify_update_duration();
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.mode == VerifiedUsersMode::Enabled
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.mode == VerifiedUsersMode::Enabled || self.mode == VerifiedUsersMode::Passive
    }

    #[must_use]
    pub fn is_passive(&self) -> bool {
        self.mode == VerifiedUsersMode::Passive
    }

    #[must_use]
    pub fn verify_expiration_duration(&self) -> Option<Duration> {
        self.verify_expiration
            .as_ref()
            .and_then(|x| parse_duration::parse(x).ok())
    }

    #[must_use]
    pub fn verify_update_duration(&self) -> Option<Duration> {
        self.verify_update_frequency
            .as_ref()
            .and_then(|x| parse_duration::parse(x).ok())
    }

    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.verify_expiration_duration().is_some() && self.verify_update_duration().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Logging {
    pub folder_path: Option<String>,
    pub file_prefix: Option<String>,
}

/// Relay observation for B2 qualification campaigns: record, as JSON Lines,
/// everything the relay learns from clients (connections, subscriptions,
/// submitted and broadcast events, with IP, user agent and NIP-42 key).
/// Read-only; disabled by default; meant for a dedicated test relay, not a
/// public one. See `src/observe.rs` and `docs/observation.md`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Observation {
    /// Turn observation on. Off by default.
    pub enabled: bool,
    /// Path to the JSON Lines file events are appended to. Required when
    /// `enabled` is true.
    pub log_path: Option<String>,
    /// Log the event content as well as its metadata. On by default.
    pub log_content: bool,
    /// If set and non-empty, only observe events of these kinds. Filters
    /// apply to `submit` and `broadcast` records; connections and
    /// subscriptions are always recorded.
    pub kinds: Option<Vec<u64>>,
    /// If set and non-empty, only observe events whose author (hex pubkey)
    /// starts with one of these prefixes.
    pub authors: Option<Vec<String>>,
    /// If set and non-empty, only observe events carrying a `g` (geohash) tag
    /// that starts with one of these prefixes (e.g. the campaign's cell).
    pub geohashes: Option<Vec<String>>,
}

/// NIP-29 relay-based groups. See `src/nip29.rs`
/// and `docs/nip29.md`. The relay secret key comes from the environment
/// (`NIP29_RELAY_SECRET`), else from `nip29.key` in the data folder; never from this file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Nip29 {
    /// Turn NIP-29 groups on. Off by default.
    pub enabled: bool,
    /// If set and non-empty, only these keys (hex) may create groups.
    pub creators: Option<Vec<String>>,
    /// Events of a group older than this are refused (late publication).
    pub max_age_seconds: u64,
    /// After a group moved from another relay is created here, its old
    /// events are accepted during this many seconds. 0 refuses moves.
    pub import_window_seconds: u64,
    /// A deleted group (9008) is kept this many days, so that the operator can save it,
    /// then erased. Meanwhile it takes no new event. 0 erases it at once.
    pub delete_after_days: u64,
    /// Days without any admin of a group: the relay then calls the admins. 0 turns the
    /// calls off.
    pub presence_days: u64,
    /// Calls, one every `presence_days`, before the relay deletes a group without admins.
    pub presence_calls: u32,
}

/// Notoriety tokens. See `src/notoriety/` and `docs/notoriety.md`. Read again on
/// SIGHUP; the lists in memory are kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
#[serde(default)]
pub struct Notoriety {
    /// Answer the TOKEN messages and brake the covered kinds. On by default.
    pub enabled: bool,
    /// Kinds that tokens cover (open channels).
    pub kinds: Vec<u64>,
    /// An event of a covered kind without a token: "accept" (flood control applies,
    /// level none for the readers) or "refuse" (`token-required:`).
    pub without_token: String,
    /// Effort of the calculation (average number of Equi-X solutions).
    pub effort: u32,
    /// Seconds to send a solution after the challenge.
    pub challenge_seconds: u64,
    /// Days a token stays valid; it is renewed after half of its life.
    pub token_days: u64,
    /// Seconds without an event after which the relay forgets the row of a key.
    pub idle_forget_seconds: u64,
    /// Key changes allowed per hour and per token.
    pub max_changes_per_hour: u8,
    /// Brakes: one event per this many seconds, and a burst.
    pub low_every_seconds: f64,
    pub low_burst: f64,
    pub medium_every_seconds: f64,
    pub medium_burst: f64,
    /// Low to medium: events, and seconds at the level.
    pub medium_after_events: u32,
    pub medium_after_seconds: u64,
    /// Medium to high: events, and seconds at the level.
    pub high_after_events: u32,
    pub high_after_seconds: u64,
    /// Most rows in the rate list, and most numbers in the spent list.
    pub max_rows: usize,
    pub max_spent: usize,
    /// File of the relay's secret (64 hex characters). Not set: `notoriety.key` in
    /// the data folder, made at the first start. The environment variable
    /// `NOTORIETY_SECRET` takes precedence.
    pub secret_file: Option<String>,
}

impl Default for Notoriety {
    fn default() -> Self {
        let d = crate::notoriety::relay::Config::default();
        Self {
            enabled: true,
            kinds: vec![20000],
            without_token: "accept".to_owned(),
            effort: d.effort,
            challenge_seconds: d.challenge_ttl,
            token_days: d.token_life / 86_400,
            idle_forget_seconds: d.idle_forget,
            max_changes_per_hour: d.max_changes_per_hour,
            low_every_seconds: d.low.every,
            low_burst: d.low.burst,
            medium_every_seconds: d.medium.every,
            medium_burst: d.medium.burst,
            medium_after_events: d.to_medium.events,
            medium_after_seconds: d.to_medium.after,
            high_after_events: d.to_high.events,
            high_after_seconds: d.to_high.after,
            max_rows: d.max_rows,
            max_spent: d.max_spent,
            secret_file: None,
        }
    }
}

/// Flood control for open channels. See `src/flood.rs` and
/// `docs/flood-control.md`. Read again on SIGHUP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
#[serde(default)]
pub struct Flood {
    /// Turn flood control on. On by default.
    pub enabled: bool,
    /// Proof of work (NIP-13 bits) always required, by kind (keys are kind numbers
    /// as text). Kinds not listed use `limits.min_pow_difficulty`, else 0.
    pub pow_by_kind: std::collections::HashMap<String, u32>,
    /// A key is "known" once the relay has accepted it this many seconds ago.
    pub known_after_seconds: u64,
    /// Window of the flood state of a channel, in seconds.
    pub window_seconds: u64,
    /// New keys in one channel within the window that start the flood state.
    /// 0: never.
    pub new_keys: u32,
    /// Proof of work a new key must bring in a channel in flood state.
    pub new_key_pow: u32,
    /// New keys accepted per minute in a channel in flood state.
    pub flood_new_keys_per_min: u32,
    /// Events per minute and burst, per key. 0: no limit.
    pub key_per_min: u32,
    pub key_burst: u32,
    /// Events per minute per address, and per network (/24 in IPv4, /48 in IPv6).
    /// 0: no limit.
    pub ip_per_min: u32,
    pub net_per_min: u32,
    /// File of Tor exit addresses (one per line), whose limits are multiplied by
    /// `tor_exit_factor`. Not set: no special case.
    pub tor_exit_list: Option<String>,
    pub tor_exit_factor: u32,
    /// Events per minute accepted in one channel; past it, new keys are refused.
    /// 0: no limit.
    pub channel_per_min: u32,
    /// Refuse a text when this many keys sent a nearly identical one in the
    /// window of the channel. 0: off.
    pub similar_count: u32,
    /// Files of patterns (regular expressions, one per line, `#` for comments)
    /// refused in the content and in the nickname (`n` tag). Not set: none.
    pub content_patterns: Option<String>,
    pub nickname_patterns: Option<String>,
    /// Days a key is remembered after its last event.
    pub key_memory_days: u64,
    /// Most keys remembered.
    pub max_keys: usize,
    /// File of the key ages, in the data folder unless absolute. Empty: none.
    pub key_memory_file: Option<String>,
    /// Largest `min_key_age` a subscription may ask, in seconds.
    pub min_key_age_max: u64,
    /// Most channels followed at the same time. When full, the quietest
    /// channels not in flood state are forgotten first.
    pub max_channels: usize,
}

impl Default for Flood {
    fn default() -> Self {
        Flood {
            enabled: true,
            pow_by_kind: std::collections::HashMap::new(),
            known_after_seconds: 600,
            window_seconds: 300,
            new_keys: 20,
            new_key_pow: 20,
            flood_new_keys_per_min: 6,
            key_per_min: 0,
            key_burst: 10,
            ip_per_min: 0,
            net_per_min: 0,
            tor_exit_list: None,
            tor_exit_factor: 10,
            channel_per_min: 300,
            similar_count: 0,
            content_patterns: None,
            nickname_patterns: None,
            key_memory_days: 30,
            max_keys: 1_000_000,
            key_memory_file: None,
            min_key_age_max: 86_400,
            max_channels: 100_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(unused)]
pub struct Settings {
    pub info: Info,
    pub diagnostics: Diagnostics,
    pub database: Database,
    pub grpc: Grpc,
    pub network: Network,
    pub limits: Limits,
    pub authorization: Authorization,
    pub pay_to_relay: PayToRelay,
    pub verified_users: VerifiedUsers,
    pub retention: Retention,
    pub options: Options,
    pub logging: Logging,
    pub observation: Observation,
    pub nip29: Nip29,
    pub flood: Flood,
    pub notoriety: Notoriety,
    /// The configuration file it was read from, read again on SIGHUP.
    #[serde(skip)]
    pub config_file: Option<String>,
}

/// The environment variable that replaces `network.listen`.
pub const LISTEN_ENV: &str = "RELAY_LISTEN";

/// The environment variable that replaces `network.metrics_listen`.
pub const METRICS_LISTEN_ENV: &str = "RELAY_METRICS_LISTEN";

impl Network {
    /// Where the relay gives its metrics: `RELAY_METRICS_LISTEN`, else `metrics_listen`,
    /// else nowhere (an empty list).
    pub fn metrics_endpoints(&self) -> Result<Vec<crate::listen::Endpoint>, String> {
        let text = std::env::var(METRICS_LISTEN_ENV)
            .ok()
            .filter(|t| !t.trim().is_empty())
            .or_else(|| self.metrics_listen.clone().filter(|t| !t.trim().is_empty()));
        match text {
            Some(t) => crate::listen::parse_list(&t),
            None => Ok(Vec::new()),
        }
    }

    /// Where the relay listens: `RELAY_LISTEN`, else `listen`, else `address` and `port`.
    pub fn endpoints(&self) -> Result<Vec<crate::listen::Endpoint>, String> {
        let text = std::env::var(LISTEN_ENV)
            .ok()
            .filter(|t| !t.trim().is_empty())
            .or_else(|| self.listen.clone().filter(|t| !t.trim().is_empty()));
        if let Some(t) = text {
            let list = crate::listen::parse_list(&t)?;
            if list.is_empty() {
                return Err(format!(
                    "{LISTEN_ENV} or network.listen: no endpoint in {t:?}"
                ));
            }
            return Ok(list);
        }
        // An IPv6 address may come with or without brackets: no « host:port » text is
        // made, so that it is never read wrong.
        let host = self
            .address
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        Ok(vec![crate::listen::Endpoint::Net {
            host: if host == "0.0.0.0" || host == "::" {
                String::new()
            } else {
                host.to_string()
            },
            port: self.port,
        }])
    }
}

impl Settings {
    pub fn new(config_file_name: &Option<String>) -> Result<Self, ConfigError> {
        let default_settings = Self::default();
        // attempt to construct settings with file
        let from_file = Self::new_from_default(&default_settings, config_file_name);
        match from_file {
            Err(e) => {
                // pass up the parse error if the config file was specified, or if
                // `config.toml` exists but cannot be read: a relay must never run on the
                // default settings while its operator believes it runs on theirs.
                // Only when there is no file at all, use the default config (with a
                // warning).
                if config_file_name.is_some() || std::path::Path::new("config.toml").exists() {
                    Err(e)
                } else {
                    eprintln!("Error reading config file ({:?})", e);
                    eprintln!("WARNING: Default configuration settings will be used");
                    Ok(default_settings)
                }
            }
            Ok(mut s) => {
                s.config_file = config_file_name.clone();
                Ok(s)
            }
        }
    }

    fn new_from_default(
        default: &Settings,
        config_file_name: &Option<String>,
    ) -> Result<Self, ConfigError> {
        let default_config_file_name = "config.toml".to_string();
        let config: &String = match config_file_name {
            Some(value) => value,
            None => &default_config_file_name,
        };
        let builder = Config::builder();
        let config: Config = builder
            // use defaults
            .add_source(Config::try_from(default)?)
            // override with file contents
            .add_source(File::with_name(config))
            .build()?;
        let mut settings: Settings = config.try_deserialize()?;
        // ensure connection pool size is logical
        assert!(
            settings.database.min_conn <= settings.database.max_conn,
            "Database min_conn setting ({}) cannot exceed max_conn ({})",
            settings.database.min_conn,
            settings.database.max_conn
        );
        // ensure durations parse
        assert!(
            settings.verified_users.is_valid(),
            "VerifiedUsers time settings could not be parsed"
        );
        // initialize durations for verified users
        settings.verified_users.init();
        // Keys: `npub`/`nsec` or hex in the file, hex inside the relay.
        settings
            .normalize_keys()
            .map_err(|e| ConfigError::Message(format!("configuration: {e}")))?;

        // Validate pay to relay settings
        if settings.pay_to_relay.enabled {
            if settings.pay_to_relay.processor == Processor::ClnRest {
                assert!(settings
                    .pay_to_relay
                    .rune_path
                    .as_ref()
                    .is_some_and(|path| path != "<rune path>"));
            } else if settings.pay_to_relay.processor == Processor::LNBits {
                assert_ne!(settings.pay_to_relay.api_secret, "");
            }
            // Should check that url is valid
            assert_ne!(settings.pay_to_relay.node_url, "");
            assert_ne!(settings.pay_to_relay.terms_message, "");

            if settings.pay_to_relay.direct_message {
                assert!(settings
                    .pay_to_relay
                    .secret_key
                    .as_ref()
                    .is_some_and(|key| key != "<nostr nsec>"));
            }
        }

        Ok(settings)
    }
}

impl Settings {
    /// Reads every key of the file as `npub`/`nsec` or hex, and keeps it in hex.
    pub fn normalize_keys(&mut self) -> Result<(), String> {
        use crate::keys::{prefix_to_hex, public_to_hex, secret_to_hex};
        if let Some(k) = &self.info.pubkey {
            self.info.pubkey = Some(public_to_hex(k).map_err(|e| format!("info.pubkey: {e}"))?);
        }
        if let Some(list) = &self.authorization.pubkey_whitelist {
            let hex = list
                .iter()
                .map(|k| public_to_hex(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("authorization.pubkey_whitelist: {e}"))?;
            self.authorization.pubkey_whitelist = Some(hex);
        }
        if let Some(list) = &self.nip29.creators {
            let hex = list
                .iter()
                .map(|k| public_to_hex(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("nip29.creators: {e}"))?;
            self.nip29.creators = Some(hex);
        }
        if let Some(list) = &self.observation.authors {
            let hex = list
                .iter()
                .map(|k| prefix_to_hex(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("observation.authors: {e}"))?;
            self.observation.authors = Some(hex);
        }
        if let Some(k) = &self.pay_to_relay.secret_key {
            // The placeholder of the example stays as it is: it is only read when enabled.
            if k != "<nostr nsec>" {
                self.pay_to_relay.secret_key =
                    Some(secret_to_hex(k).map_err(|e| format!("pay_to_relay.secret_key: {e}"))?);
            }
        }
        Ok(())
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            info: Info {
                relay_url: None,
                relay_aliases: None,
                name: Some("Unnamed nostr-rs-relay".to_owned()),
                description: None,
                pubkey: None,
                contact: None,
                favicon: None,
                relay_icon: None,
                relay_page: None,
            },
            diagnostics: Diagnostics { tracing: false },
            database: Database {
                data_directory: ".".to_owned(),
                engine: "sqlite".to_owned(),
                in_memory: false,
                min_conn: 4,
                max_conn: 8,
                connection: "".to_owned(),
                connection_write: None,
            },
            grpc: Grpc {
                event_admission_server: None,
                restricts_write: false,
                admission_timeout_ms: 2000,
            },
            network: Network {
                port: 8080,
                ping_interval_seconds: 300,
                address: String::new(),
                listen: None,
                metrics_listen: None,
                remote_ip_header: None,
                trusted_proxy: None,
            },
            limits: Limits {
                messages_per_sec: None,
                ephemeral_messages_per_sec: None,
                max_inflight_events_per_conn: 128,
                admission_concurrency: 32,
                subscriptions_per_min: None,
                db_conns_per_client: None,
                max_blocking_threads: 16,
                max_event_bytes: Some(2 << 17),      // 128K
                max_ws_message_bytes: Some(2 << 17), // 128K
                max_ws_frame_bytes: Some(2 << 17),   // 128K
                broadcast_buffer: 16384,
                event_persist_buffer: 4096,
                event_kind_blacklist: None,
                event_kind_allowlist: None,
                limit_scrapers: false,
                max_subscriptions: None,
                max_subid_length: None,
                max_limit: None,
                max_event_tags: None,
                max_content_length: None,
                min_pow_difficulty: None,
                auth_required: None,
                payment_required: None,
                restricted_writes: None,
                created_at_lower_limit: None,
                created_at_upper_limit: None,
                default_limit: None,
            },
            authorization: Authorization {
                pubkey_whitelist: None, // Allow any address to publish
                nip42_auth: false,      // Disable NIP-42 authentication
                nip42_dms: false,       // Send DMs to everybody
            },
            pay_to_relay: PayToRelay {
                enabled: false,
                admission_cost: 4200,
                cost_per_event: 0,
                terms_message: "".to_string(),
                node_url: "".to_string(),
                api_secret: "".to_string(),
                rune_path: None,
                sign_ups: false,
                direct_message: false,
                secret_key: None,
                processor: Processor::LNBits,
            },
            verified_users: VerifiedUsers {
                mode: VerifiedUsersMode::Disabled,
                domain_whitelist: None,
                domain_blacklist: None,
                verify_expiration: Some("1 week".to_owned()),
                verify_update_frequency: Some("1 day".to_owned()),
                verify_expiration_duration: None,
                verify_update_frequency_duration: None,
                max_consecutive_failures: 20,
            },
            retention: Retention {
                max_events: None,          // max events
                max_bytes: None,           // max size
                persist_days: None,        // oldest message
                whitelist_addresses: None, // whitelisted addresses (never delete)
            },
            options: Options {
                reject_future_seconds: None, // Reject events in the future if defined
            },
            logging: Logging {
                folder_path: None,
                file_prefix: None,
            },
            observation: Observation {
                enabled: false,
                log_path: None,
                log_content: true,
                kinds: None,
                authors: None,
                geohashes: None,
            },
            nip29: Nip29 {
                enabled: false,
                creators: None,
                max_age_seconds: 3600,
                import_window_seconds: 600,
                delete_after_days: 10,
                presence_days: 10,
                presence_calls: 3,
            },
            flood: Flood::default(),
            notoriety: Notoriety::default(),
            config_file: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listen::Endpoint;

    fn net(host: &str, port: u16) -> Endpoint {
        Endpoint::Net {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn the_administrator_chooses_where_the_relay_listens() {
        let mut n = Settings::default().network;
        // Default: every interface, IPv6 first.
        assert_eq!(n.endpoints(), Ok(vec![net("", 8080)]));
        // An IPv6 address, with or without brackets, never panics.
        n.address = "2001:db8::1".into();
        assert_eq!(n.endpoints(), Ok(vec![net("2001:db8::1", 8080)]));
        n.address = "[2001:db8::1]".into();
        assert_eq!(n.endpoints(), Ok(vec![net("2001:db8::1", 8080)]));
        // The old « 0.0.0.0 » means every interface: IPv6 too.
        n.address = "0.0.0.0".into();
        assert_eq!(n.endpoints(), Ok(vec![net("", 8080)]));
        n.listen = Some("[::1]:7000, unix:/run/relay.sock".into());
        let e = n.endpoints().unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0], net("::1", 7000));
        n.listen = Some("host:port".into());
        assert!(n.endpoints().is_err());
    }

    #[test]
    fn metrics_are_off_unless_the_administrator_chooses() {
        let mut n = Settings::default().network;
        if std::env::var(METRICS_LISTEN_ENV).is_ok() {
            return;
        }
        assert_eq!(n.metrics_endpoints(), Ok(vec![]));
        n.metrics_listen = Some(" ".into());
        assert_eq!(n.metrics_endpoints(), Ok(vec![]));
        n.metrics_listen = Some(":9100".into());
        assert_eq!(n.metrics_endpoints(), Ok(vec![net("", 9100)]));
        n.metrics_listen = Some("host:port".into());
        assert!(n.metrics_endpoints().is_err());
    }

    #[test]
    fn keys_of_the_file_may_be_npub_or_hex() {
        let hex = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
        let npub = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";
        let mut s = Settings::default();
        s.info.pubkey = Some(npub.into());
        s.authorization.pubkey_whitelist = Some(vec![npub.into(), hex.to_uppercase()]);
        s.nip29.creators = Some(vec![npub.into()]);
        s.observation.authors = Some(vec![npub.into(), "3BF0".into()]);
        s.normalize_keys().unwrap();
        assert_eq!(s.info.pubkey.as_deref(), Some(hex));
        assert_eq!(
            s.authorization.pubkey_whitelist,
            Some(vec![hex.into(), hex.into()])
        );
        assert_eq!(s.nip29.creators, Some(vec![hex.to_string()]));
        assert_eq!(s.observation.authors, Some(vec![hex.into(), "3bf0".into()]));
        s.info.pubkey = Some("npub1wrong".into());
        assert!(s.normalize_keys().is_err());
    }
}
