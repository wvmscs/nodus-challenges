//! Server process
use crate::close::Close;
use crate::close::CloseCmd;
use crate::config::{Settings, VerifiedUsersMode};
use crate::conn;
use crate::db;
use crate::db::SubmittedEvent;
use crate::db::DB_FILE;
use crate::error::{Error, Result};
use crate::event::Event;
use crate::event::EventCmd;
use crate::event::EventWrapper;
use crate::info::RelayInfo;
use crate::nip05;
use crate::notice::Notice;
use crate::payment;
use crate::payment::InvoiceInfo;
use crate::payment::PaymentMessage;
use crate::repo::NostrRepo;
use crate::server::Error::CommandUnknownError;
use crate::server::EventWrapper::{WrappedAuth, WrappedEvent};
use crate::subscription::Subscription;
use futures::SinkExt;
use futures::StreamExt;
use governor::{Quota, RateLimiter};
use http::header::HeaderMap;
use hyper::body::to_bytes;
use hyper::header::ACCEPT;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{header, upgrade, Body, Request, Response, StatusCode};
use nostr::key::FromPkStr;
use nostr::key::Keys;
use prometheus::IntCounterVec;
use prometheus::IntGauge;
use prometheus::IntGaugeVec;
use prometheus::{Encoder, Histogram, HistogramOpts, IntCounter, Opts, Registry, TextEncoder};
use qrcode::render::svg;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::File;
use std::io::BufReader;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver as MpscReceiver;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tokio::runtime::Builder;
use tokio::sync::broadcast::{self, Receiver, Sender};
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, error, info, trace, warn};
use tungstenite::error::CapacityError::MessageTooLong;
use tungstenite::error::Error as WsError;
use tungstenite::handshake;
use tungstenite::protocol::Message;
use tungstenite::protocol::WebSocketConfig;

/// Handle arbitrary HTTP requests, including for `WebSocket` upgrades.
#[allow(clippy::too_many_arguments)]
async fn handle_web_request(
    mut request: Request<Body>,
    repo: Arc<dyn NostrRepo>,
    settings: Settings,
    remote_addr: SocketAddr,
    broadcast: Sender<Event>,
    event_tx: tokio::sync::mpsc::Sender<SubmittedEvent>,
    payment_tx: tokio::sync::broadcast::Sender<PaymentMessage>,
    shutdown: Receiver<()>,
    favicon: Option<Vec<u8>>,
    metrics: NostrMetrics,
) -> Result<Response<Body>, Infallible> {
    match (
        request.uri().path(),
        request.headers().contains_key(header::UPGRADE),
    ) {
        // Request for / as websocket
        ("/", true) => {
            trace!("websocket with upgrade request");
            //assume request is a handshake, so create the handshake response
            let response = match handshake::server::create_response_with_body(&request, || {
                Body::empty()
            }) {
                Ok(response) => {
                    //in case the handshake response creation succeeds,
                    //spawn a task to handle the websocket connection
                    tokio::spawn(async move {
                        //using the hyper feature of upgrading a connection
                        match upgrade::on(&mut request).await {
                            //if successfully upgraded
                            Ok(upgraded) => {
                                // set WebSocket configuration options
                                let config = WebSocketConfig {
                                    max_send_queue: Some(1024),
                                    max_message_size: settings.limits.max_ws_message_bytes,
                                    max_frame_size: settings.limits.max_ws_frame_bytes,
                                    ..Default::default()
                                };
                                //create a websocket stream from the upgraded object
                                let ws_stream = WebSocketStream::from_raw_socket(
                                    //pass the upgraded object
                                    //as the base layer stream of the Websocket
                                    upgraded,
                                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                                    Some(config),
                                )
                                .await;
                                let origin = get_header_string("origin", request.headers());
                                let user_agent = get_header_string("user-agent", request.headers());
                                // The client's address: from `remote_ip_header` when the
                                // connection comes from the front (`trusted_proxy`), else
                                // the address of the connection.
                                let header_ip = settings
                                    .network
                                    .remote_ip_header
                                    .as_ref()
                                    .and_then(|x| get_header_string(x, request.headers()));
                                let remote_ip =
                                    crate::front::client_ip(remote_addr.ip(), header_ip.as_deref());
                                let client_info = ClientInfo {
                                    remote_ip,
                                    user_agent,
                                    origin,
                                };
                                // spawn a nostr server with our websocket
                                tokio::spawn(nostr_server(
                                    repo,
                                    client_info,
                                    settings,
                                    ws_stream,
                                    broadcast,
                                    event_tx,
                                    shutdown,
                                    metrics,
                                ));
                            }
                            // todo: trace, don't print...
                            Err(e) => println!(
                                "error when trying to upgrade connection \
                                 from address {remote_addr} to websocket connection. \
                                 Error is: {e}",
                            ),
                        }
                    });
                    //return the response to the handshake request
                    response
                }
                Err(error) => {
                    warn!("websocket response failed");
                    let mut res =
                        Response::new(Body::from(format!("Failed to create websocket: {error}")));
                    *res.status_mut() = StatusCode::BAD_REQUEST;
                    return Ok(res);
                }
            };
            Ok::<_, Infallible>(response)
        }
        // Request for Relay info
        ("/", false) => {
            // handle request at root with no upgrade header
            // Check if this is a nostr server info request
            let accept_header = &request.headers().get(ACCEPT);
            // check if application/nostr+json is included
            if let Some(media_types) = accept_header {
                if let Ok(mt_str) = media_types.to_str() {
                    if mt_str.contains("application/nostr+json") {
                        // build a relay info response
                        debug!("Responding to server info request");
                        let mut rinfo = RelayInfo::from(settings);
                        // The name the client asked for, if it is one of the relay's.
                        let host = get_header_string("x-forwarded-host", request.headers())
                            .or_else(|| get_header_string("host", request.headers()));
                        if let Some(url) = crate::front::url_for_host(host.as_deref()) {
                            rinfo.id = Some(url);
                        }
                        let b = Body::from(serde_json::to_string_pretty(&rinfo).unwrap());
                        return Ok(Response::builder()
                            .status(200)
                            .header("Content-Type", "application/nostr+json")
                            .header("Access-Control-Allow-Origin", "*")
                            .body(b)
                            .unwrap());
                    }
                }
            }

            // Redirect users to join page when pay to relay enabled
            if settings.pay_to_relay.enabled {
                return Ok(Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header("location", "/join")
                    .body(Body::empty())
                    .unwrap());
            }

            if let Some(relay_file_path) = settings.info.relay_page {
                match file_bytes(&relay_file_path) {
                    Ok(file_content) => {
                        return Ok(Response::builder()
                            .status(200)
                            .header("Content-Type", "text/html; charset=UTF-8")
                            .body(Body::from(file_content))
                            .expect("request builder"));
                    }
                    Err(err) => {
                        error!("Failed to read relay_page file: {}. Will use default", err);
                    }
                }
            }

            Ok(Response::builder()
                .status(200)
                .header("Content-Type", "text/plain")
                .body(Body::from("Please use a Nostr client to connect."))
                .unwrap())
        }
        ("/favicon.ico", false) => {
            if let Some(favicon_bytes) = favicon {
                info!("returning favicon");
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", "image/x-icon")
                    // 1 month cache
                    .header("Cache-Control", "public, max-age=2419200")
                    .body(Body::from(favicon_bytes))
                    .unwrap())
            } else {
                Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from(""))
                    .unwrap())
            }
        }
        // LN bits callback endpoint for paid invoices
        ("/lnbits", false) => {
            let callback: payment::lnbits::LNBitsCallback =
                serde_json::from_slice(&to_bytes(request.into_body()).await.unwrap()).unwrap();
            debug!("LNBits callback: {callback:?}");

            if let Err(e) = payment_tx.send(PaymentMessage::InvoicePaid(callback.payment_hash)) {
                warn!("Could not send invoice update: {}", e);
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Body::from("Error processing callback"))
                    .unwrap());
            }

            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("ok"))
                .unwrap())
        }
        // Endpoint for relays terms
        ("/terms", false) => Ok(Response::builder()
            .status(200)
            .header("Content-Type", "text/plain")
            .body(Body::from(settings.pay_to_relay.terms_message))
            .unwrap()),
        // Endpoint to allow users to sign up
        ("/join", false) => {
            // Stops sign ups if disabled
            if !settings.pay_to_relay.sign_ups {
                return Ok(Response::builder()
                    .status(401)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("Sorry, joining is not allowed at the moment"))
                    .unwrap());
            }

            let html = r#"
<!doctype HTML>
<head>
  <meta charset="UTF-8">
  <style>
    body {
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      font-family: Arial, sans-serif;
      background-color: #6320a7;
      color: white;
    }

    .container {
      display: flex;
      justify-content: center;
      align-items: center;
      height: 400px;
    }

    a {
      color: pink;
    }

    input[type="text"] {
        width: 100%;
        max-width: 500px;
        box-sizing: border-box;
        overflow-x: auto;
        white-space: nowrap;
    }
  </style>
</head>
<body>
  <div style="width:75%;">
    <h1>Enter your pubkey</h1>
    <form action="/invoice" onsubmit="return checkForm(this);">
      <input type="text" name="pubkey" id="pubkey-input"><br><br>
      <input type="checkbox" id="terms" required>
      <label for="terms">I agree to the <a href="/terms">terms and conditions</a></label><br><br>
      <button type="submit">Submit</button>
    </form>
    <button id="get-public-key-btn">Get Public Key</button>
  </div>
  <script>
    function checkForm(form) {
      if (!form.terms.checked) {
        alert("Please agree to the terms and conditions");
        return false;
      }
      return true;
    }

    const pubkeyInput = document.getElementById('pubkey-input');
      const getPublicKeyBtn = document.getElementById('get-public-key-btn');
      getPublicKeyBtn.addEventListener('click', async function() {
        try {
          const publicKey = await window.nostr.getPublicKey();
          pubkeyInput.value = publicKey;
        } catch (error) {
          console.error(error);
        }
      });
  </script>
</body>
</html>
            "#;
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(html))
                .unwrap())
        }
        // Endpoint to display invoice
        ("/invoice", false) => {
            // Stops sign ups if disabled
            if !settings.pay_to_relay.sign_ups {
                return Ok(Response::builder()
                    .status(401)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("Sorry, joining is not allowed at the moment"))
                    .unwrap());
            }

            // Get query pubkey from query string
            let pubkey = get_pubkey(request);

            // Redirect back to join page if no pub key is found in query string
            if pubkey.is_none() {
                return Ok(Response::builder()
                    .status(404)
                    .header("location", "/join")
                    .body(Body::empty())
                    .unwrap());
            }

            // Checks key is valid
            let pubkey = pubkey.unwrap();
            let key = Keys::from_pk_str(&pubkey);
            if key.is_err() {
                return Ok(Response::builder()
                    .status(401)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("Looks like your key is invalid"))
                    .unwrap());
            }

            // Checks if user is already admitted
            let payment_message;
            if let Ok((admission_status, _)) = repo.get_account_balance(&key.unwrap()).await {
                if admission_status {
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from("Already admitted"))
                        .unwrap());
                } else {
                    payment_message = PaymentMessage::CheckAccount(pubkey.clone());
                }
            } else {
                payment_message = PaymentMessage::NewAccount(pubkey.clone());
            }

            // Send message on payment channel requesting invoice
            if payment_tx.send(payment_message).is_err() {
                warn!("Could not send payment tx");
                return Ok(Response::builder()
                    .status(501)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("Sorry, something went wrong"))
                    .unwrap());
            }

            // wait for message with invoice back that matched the pub key
            let mut invoice_info: Option<InvoiceInfo> = None;
            while let Ok(msg) = payment_tx.subscribe().recv().await {
                match msg {
                    PaymentMessage::Invoice(m_pubkey, m_invoice_info) => {
                        if m_pubkey == pubkey.clone() {
                            invoice_info = Some(m_invoice_info);
                            break;
                        }
                    }
                    PaymentMessage::AccountAdmitted(m_pubkey) => {
                        if m_pubkey == pubkey.clone() {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::from("Already admitted"))
                                .unwrap());
                        }
                    }
                    _ => (),
                }
            }

            // Return early if cant get invoice
            if invoice_info.is_none() {
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Body::from("Sorry, could not get invoice"))
                    .unwrap());
            }

            // Since invoice is checked to be not none, unwrap
            let invoice_info = invoice_info.unwrap();

            let qr_code: String;
            if let Ok(code) = QrCode::new(invoice_info.bolt11.as_bytes()) {
                qr_code = code
                    .render()
                    .min_dimensions(200, 200)
                    .dark_color(svg::Color("#800000"))
                    .light_color(svg::Color("#ffff80"))
                    .build();
            } else {
                qr_code = "Could not render image".to_string();
            }

            let html_result = format!(
                r#"
<!DOCTYPE html>
<html>
  <head>
  <meta charset="UTF-8">
    <style>
      body {{
        display: flex;
        flex-direction: column;
        align-items: center;
        text-align: center;
        font-family: Arial, sans-serif;
        background-color:  #6320a7 ;
        color: white;
      }}
      #copy-button {{
        background-color: #bb5f0d ;
        color: white;
        padding: 10px 20px;
        border-radius: 5px;
        border: none;
        cursor: pointer;
      }}
      #copy-button:hover {{
        background-color: #8f29f4;
      }}
    .container {{
        display: flex;
        justify-content: center;
        align-items: center;
        height: 400px;
    }}
    a {{
        color: pink;
    }}
    </style>
  </head>
  <body>
    <div style="width:75%;">
      <h3>
        To use this relay, an admission fee of {} sats is required. By paying the fee, you agree to the <a href='terms'>terms</a>.
      </h3>
    </div>
    <div>
        <div style="max-height: 300px;">
            {}
        </div>
    </div>
    <div>
    <div style="width: 75%;">
        <p style="overflow-wrap: break-word; width: 500px;">{}</p>
        <button id="copy-button">Copy</button>
    </div>
    <div>
        <p> This page will not refresh </p>
        <p> Verify admission <a href=/account?pubkey={}>here</a> once you have paid</p>
    </div>
    </div>
  </body>
</html>


<script>
  const copyButton = document.getElementById("copy-button");
  if (navigator.clipboard) {{
    copyButton.addEventListener("click", function() {{
      const textToCopy = "{}";
      navigator.clipboard.writeText(textToCopy).then(function() {{
        console.log("Text copied to clipboard");
      }}, function(err) {{
        console.error("Could not copy text: ", err);
      }});
    }});
  }} else {{
    copyButton.style.display = "none";
    console.warn("Clipboard API is not supported in this browser");
  }}
</script>
"#,
                settings.pay_to_relay.admission_cost,
                qr_code,
                invoice_info.bolt11,
                pubkey,
                invoice_info.bolt11
            );

            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(html_result))
                .unwrap())
        }
        ("/account", false) => {
            // Stops sign ups if disabled
            if !settings.pay_to_relay.enabled {
                return Ok(Response::builder()
                    .status(401)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("This relay is not paid"))
                    .unwrap());
            }

            // Gets the pubkey from query string
            let pubkey = get_pubkey(request);

            // Redirect back to join page if no pub key is found in query string
            if pubkey.is_none() {
                return Ok(Response::builder()
                    .status(404)
                    .header("location", "/join")
                    .body(Body::empty())
                    .unwrap());
            }

            // Checks key is valid
            let pubkey = pubkey.unwrap();
            let key = Keys::from_pk_str(&pubkey);
            if key.is_err() {
                return Ok(Response::builder()
                    .status(401)
                    .header("Content-Type", "text/plain")
                    .body(Body::from("Looks like your key is invalid"))
                    .unwrap());
            }

            // Account is checked async so user will have to refresh the page a couple times after
            // they have paid.
            if let Err(e) = payment_tx.send(PaymentMessage::CheckAccount(pubkey.clone())) {
                warn!("Could not check account: {}", e);
            }
            // Checks if user is already admitted
            let text =
                if let Ok((admission_status, _)) = repo.get_account_balance(&key.unwrap()).await {
                    if admission_status {
                        r#"<span style="color: green;">is</span>"#
                    } else {
                        r#"<span style="color: red;">is not</span>"#
                    }
                } else {
                    "Could not get admission status"
                };

            let html_result = format!(
                r#"
            <!DOCTYPE html>
<html>
  <head>
    <meta charset="UTF-8">
    <style>
      body {{
        display: flex;
        flex-direction: column;
        align-items: center;
        text-align: center;
        font-family: Arial, sans-serif;
        background-color: #6320a7;
        color: white;
        height: 100vh;
      }}
    </style>
  </head>
  <body>
    <div>
      <h5>{} {} admitted</h5>
    </div>
  </body>
</html>


            "#,
                pubkey, text
            );

            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(html_result))
                .unwrap())
        }
        // later balance
        (_, _) => {
            // handle any other url
            Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from("Nothing here."))
                .unwrap())
        }
    }
}

// Get pubkey from request query string
fn get_pubkey(request: Request<Body>) -> Option<String> {
    let query = request.uri().query().unwrap_or("").to_string();

    // Gets the pubkey value from query string
    query.split('&').fold(None, |acc, pair| {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next();
        let value = parts.next();
        if key == Some("pubkey") {
            return value.map(|s| s.to_owned());
        }
        acc
    })
}

fn get_header_string(header: &str, headers: &HeaderMap) -> Option<String> {
    headers
        .get(header)
        .and_then(|x| x.to_str().ok().map(std::string::ToString::to_string))
}

// return on a control-c or internally requested shutdown signal
async fn ctrl_c_or_signal(mut shutdown_signal: Receiver<()>) {
    let mut term_signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("could not define signal");
    #[allow(clippy::never_loop)]
    loop {
        tokio::select! {
            _ = shutdown_signal.recv() => {
                info!("Shutting down webserver as requested");
                // server shutting down, exit loop
                break;
            },
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down webserver due to SIGINT");
                break;
            },
            _ = term_signal.recv() => {
                info!("Shutting down webserver due to SIGTERM");
                break;
            },
        }
    }
}

fn create_metrics() -> (Registry, NostrMetrics) {
    // setup prometheus registry
    let registry = Registry::new();

    let query_sub = Histogram::with_opts(HistogramOpts::new(
        "nostr_query_seconds",
        "Subscription response times",
    ))
    .unwrap();
    let query_db = Histogram::with_opts(HistogramOpts::new(
        "nostr_filter_seconds",
        "Filter SQL query times",
    ))
    .unwrap();
    let write_events = Histogram::with_opts(HistogramOpts::new(
        "nostr_events_write_seconds",
        "Event writing response times",
    ))
    .unwrap();
    let sent_events = IntCounterVec::new(
        Opts::new("nostr_events_sent_total", "Events sent to clients"),
        vec!["source"].as_slice(),
    )
    .unwrap();
    let connections =
        IntCounter::with_opts(Opts::new("nostr_connections_total", "New connections")).unwrap();
    let db_connections = IntGauge::with_opts(Opts::new(
        "nostr_db_connections",
        "Active database connections",
    ))
    .unwrap();
    let query_aborts = IntCounterVec::new(
        Opts::new("nostr_query_abort_total", "Aborted queries"),
        vec!["reason"].as_slice(),
    )
    .unwrap();
    let cmd_req = IntCounter::with_opts(Opts::new("nostr_cmd_req_total", "REQ commands")).unwrap();
    let cmd_event =
        IntCounter::with_opts(Opts::new("nostr_cmd_event_total", "EVENT commands")).unwrap();
    let cmd_close =
        IntCounter::with_opts(Opts::new("nostr_cmd_close_total", "CLOSE commands")).unwrap();
    let cmd_auth =
        IntCounter::with_opts(Opts::new("nostr_cmd_auth_total", "AUTH commands")).unwrap();
    let disconnects = IntCounterVec::new(
        Opts::new("nostr_disconnects_total", "Client disconnects"),
        vec!["reason"].as_slice(),
    )
    .unwrap();
    let rate_limited = IntCounterVec::new(
        Opts::new(
            "nostr_events_rate_limited_total",
            "Events refused with rate-limited",
        ),
        vec!["reason"].as_slice(),
    )
    .unwrap();
    let connections_open = IntGauge::with_opts(Opts::new(
        "nostr_connections_open",
        "Client connections open now",
    ))
    .unwrap();
    let subscriptions_open = IntGauge::with_opts(Opts::new(
        "nostr_subscriptions_open",
        "Subscriptions (REQ) open now, all connections",
    ))
    .unwrap();
    let event_queue = IntGauge::with_opts(Opts::new(
        "nostr_event_queue",
        "Events waiting to be checked and stored",
    ))
    .unwrap();
    let event_queue_max = IntGauge::with_opts(Opts::new(
        "nostr_event_queue_max",
        "Size of the event queue (event_persist_buffer)",
    ))
    .unwrap();
    let db_bytes = IntGauge::with_opts(Opts::new(
        "nostr_db_bytes",
        "Size of the SQLite database files",
    ))
    .unwrap();
    let nip29_groups =
        IntGauge::with_opts(Opts::new("nostr_nip29_groups", "NIP-29 groups kept")).unwrap();
    let flood_refused = IntCounterVec::new(
        Opts::new(
            "nostr_flood_refused_total",
            "Events refused by flood control, by reason",
        ),
        vec!["reason"].as_slice(),
    )
    .unwrap();
    let flood_channels = IntGauge::with_opts(Opts::new(
        "nostr_flood_channels",
        "Channels in flood state now",
    ))
    .unwrap();
    let flood_keys = IntGauge::with_opts(Opts::new(
        "nostr_flood_keys",
        "Keys whose age the relay keeps",
    ))
    .unwrap();
    let notoriety_rows = IntGauge::with_opts(Opts::new(
        "nostr_notoriety_rows",
        "Rows of the notoriety rate list",
    ))
    .unwrap();
    let notoriety_spent = IntGauge::with_opts(Opts::new(
        "nostr_notoriety_spent",
        "Token numbers in the notoriety spent list",
    ))
    .unwrap();
    let notoriety_bytes = IntGauge::with_opts(Opts::new(
        "nostr_notoriety_bytes",
        "Estimated memory of both notoriety lists, in bytes",
    ))
    .unwrap();
    let build_info = IntGaugeVec::new(
        Opts::new("nostr_relay_build_info", "Version of the relay (value 1)"),
        &["version", "commit"],
    )
    .unwrap();
    build_info
        .with_label_values(&[
            env!("CARGO_PKG_VERSION"),
            option_env!("SOURCE_COMMIT")
                .filter(|c| !c.is_empty())
                .unwrap_or("unknown"),
        ])
        .set(1);
    for g in [
        &connections_open,
        &subscriptions_open,
        &event_queue,
        &event_queue_max,
        &db_bytes,
        &nip29_groups,
        &flood_channels,
        &flood_keys,
        &notoriety_rows,
        &notoriety_spent,
        &notoriety_bytes,
    ] {
        registry.register(Box::new(g.clone())).unwrap();
    }
    registry.register(Box::new(build_info)).unwrap();
    registry.register(Box::new(rate_limited.clone())).unwrap();
    registry.register(Box::new(flood_refused.clone())).unwrap();
    registry.register(Box::new(query_sub.clone())).unwrap();
    registry.register(Box::new(query_db.clone())).unwrap();
    registry.register(Box::new(write_events.clone())).unwrap();
    registry.register(Box::new(sent_events.clone())).unwrap();
    registry.register(Box::new(connections.clone())).unwrap();
    registry.register(Box::new(db_connections.clone())).unwrap();
    registry.register(Box::new(query_aborts.clone())).unwrap();
    registry.register(Box::new(cmd_req.clone())).unwrap();
    registry.register(Box::new(cmd_event.clone())).unwrap();
    registry.register(Box::new(cmd_close.clone())).unwrap();
    registry.register(Box::new(cmd_auth.clone())).unwrap();
    registry.register(Box::new(disconnects.clone())).unwrap();
    let metrics = NostrMetrics {
        query_sub,
        query_db,
        write_events,
        sent_events,
        connections,
        db_connections,
        disconnects,
        query_aborts,
        cmd_req,
        cmd_event,
        cmd_close,
        cmd_auth,
        rate_limited,
        connections_open,
        subscriptions_open,
        event_queue,
        event_queue_max,
        db_bytes,
        nip29_groups,
        flood_refused,
        flood_channels,
        flood_keys,
        notoriety_rows,
        notoriety_spent,
        notoriety_bytes,
    };
    (registry, metrics)
}

fn file_bytes(path: &str) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut buffer = Vec::new();
    // Read file into vector.
    reader.read_to_end(&mut buffer)?;
    Ok(buffer)
}

/// Start running a Nostr relay server.
pub fn start_server(settings: &Settings, shutdown_rx: MpscReceiver<()>) -> Result<(), Error> {
    trace!("Config: {:?}", settings);
    // do some config validation.
    if !Path::new(&settings.database.data_directory).is_dir() {
        error!("Database directory does not exist");
        return Err(Error::DatabaseDirError);
    }
    // Where the relay listens: the administrator's choice (`network.listen`,
    // `RELAY_LISTEN`, or `address` and `port`), IPv6 first.
    let endpoints = settings.network.endpoints().map_err(|e| {
        error!("listening: {}", e);
        Error::CustomError(e)
    })?;
    // The names of the relay and the addresses of its HTTPS front.
    crate::front::set(settings).map_err(|e| {
        error!("{}", e);
        Error::CustomError(e)
    })?;
    // Where the relay gives its metrics: nowhere unless the administrator chooses.
    let metrics_endpoints = settings.network.metrics_endpoints().map_err(|e| {
        error!("metrics: {}", e);
        Error::CustomError(e)
    })?;
    // NIP-29 groups: the relay key comes from the environment, else from the data folder.
    if let Err(e) = crate::nip29::init(
        &settings.nip29,
        settings.authorization.nip42_auth,
        &settings.database.data_directory,
    ) {
        error!("{}", e);
        return Err(Error::CustomError(e));
    }
    // Flood control for open channels (key ages kept in the data folder).
    crate::flood::init(
        &settings.flood,
        settings.limits.min_pow_difficulty,
        &settings.database.data_directory,
    );
    // Notoriety tokens (secret kept in the data folder).
    crate::notoriety::global::init(&settings.notoriety, &settings.database.data_directory);
    // address whitelisting settings
    if let Some(addr_whitelist) = &settings.authorization.pubkey_whitelist {
        info!(
            "Event publishing restricted to {} pubkey(s)",
            addr_whitelist.len()
        );
    }
    // check if NIP-05 enforced user verification is on
    if settings.verified_users.is_active() {
        info!(
            "NIP-05 user verification mode:{:?}",
            settings.verified_users.mode
        );
        if let Some(d) = settings.verified_users.verify_update_duration() {
            info!("NIP-05 check user verification every:   {:?}", d);
        }
        if let Some(d) = settings.verified_users.verify_expiration_duration() {
            info!("NIP-05 user verification expires after: {:?}", d);
        }
        if let Some(wl) = &settings.verified_users.domain_whitelist {
            info!("NIP-05 domain whitelist: {:?}", wl);
        }
        if let Some(bl) = &settings.verified_users.domain_blacklist {
            info!("NIP-05 domain blacklist: {:?}", bl);
        }
    }
    // configure tokio runtime
    let rt = Builder::new_multi_thread()
        .enable_all()
        .thread_name_fn(|| {
            // give each thread a unique numeric name
            static ATOMIC_ID: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(0);
            let id = ATOMIC_ID.fetch_add(1, Ordering::SeqCst);
            format!("tokio-ws-{id}")
        })
        // limit concurrent SQLite blocking threads
        .max_blocking_threads(settings.limits.max_blocking_threads)
        .on_thread_start(|| {
            trace!("started new thread: {:?}", std::thread::current().name());
        })
        .on_thread_stop(|| {
            trace!("stopped thread: {:?}", std::thread::current().name());
        })
        .build()
        .unwrap();
    // start tokio
    let config_file = settings.config_file.clone();
    rt.block_on(async {
        let broadcast_buffer_limit = settings.limits.broadcast_buffer;
        let persist_buffer_limit = settings.limits.event_persist_buffer;
        let verified_users_active = settings.verified_users.is_active();
        let settings = settings.clone();
        info!("listening on: {}", crate::listen::list_text(&endpoints));
        // all client-submitted valid events are broadcast to every
        // other client on this channel.  This should be large enough
        // to accommodate slower readers (messages are dropped if
        // clients can not keep up).
        let (bcast_tx, _) = broadcast::channel::<Event>(broadcast_buffer_limit);
        // validated events that need to be persisted are sent to the
        // database on via this channel.
        let (event_tx, event_rx) = mpsc::channel::<SubmittedEvent>(persist_buffer_limit);
        // establish a channel for letting all threads now about a
        // requested server shutdown.
        let (invoke_shutdown, shutdown_listen) = broadcast::channel::<()>(1);
        // create a channel for sending any new metadata event.  These
        // will get processed relatively slowly (a potentially
        // multi-second blocking HTTP call) on a single thread, so we
        // buffer requests on the channel.  No harm in dropping events
        // here, since we are protecting against DoS.  This can make
        // it difficult to setup initial metadata in bulk, since
        // overwhelming this will drop events and won't register
        // metadata events.
        let (metadata_tx, metadata_rx) = broadcast::channel::<Event>(4096);

        let (payment_tx, payment_rx) = broadcast::channel::<PaymentMessage>(4096);

        let (registry, metrics) = create_metrics();

        // build a repository for events
        let repo = db::build_repo(&settings, metrics.clone()).await;
        // NIP-29 groups: rebuild their state before accepting events.
        crate::nip29::replay(&repo).await;
        tokio::task::spawn(crate::nip29::upkeep(repo.clone(), bcast_tx.clone()));
        // start the database writer task.  Give it a channel for
        // writing events, and for publishing events that have been
        // written (to all connected clients).
        tokio::task::spawn(db::db_writer(
            repo.clone(),
            settings.clone(),
            event_rx,
            bcast_tx.clone(),
            metadata_tx.clone(),
            payment_tx.clone(),
            shutdown_listen,
            metrics.clone(),
        ));
        info!("db writer created");

        // start the observation task if enabled: it records what the relay
        // learns from clients (connections, subscriptions, submitted and
        // broadcast events), for B2 qualification. Read-only.
        crate::observe::start(
            &settings.observation,
            bcast_tx.subscribe(),
            invoke_shutdown.subscribe(),
        );

        // create a nip-05 verifier thread; if enabled.
        if settings.verified_users.mode != VerifiedUsersMode::Disabled {
            let verifier_opt = nip05::Verifier::new(
                repo.clone(),
                metadata_rx,
                bcast_tx.clone(),
                settings.clone(),
            );
            if let Ok(mut v) = verifier_opt {
                if verified_users_active {
                    tokio::task::spawn(async move {
                        info!("starting up NIP-05 verifier...");
                        v.run().await;
                    });
                }
            }
        }

        // Create payments thread if pay to relay enabled
        if settings.pay_to_relay.enabled {
            let payment_opt = payment::Payment::new(
                repo.clone(),
                payment_tx.clone(),
                payment_rx,
                bcast_tx.clone(),
                settings.clone(),
            );
            match payment_opt {
                Ok(mut p) => {
                    tokio::task::spawn(async move {
                        info!("starting payment process ...");
                        p.run().await;
                    });
                }
                Err(e) => {
                    error!("Failed to start payment process {e}");
                    std::process::exit(1);
                }
            }
        }

        // listen for (external to tokio) shutdown request
        let controlled_shutdown = invoke_shutdown.clone();
        tokio::spawn(async move {
            info!("control message listener started");
            match shutdown_rx.recv() {
                Ok(()) => {
                    info!("control message requesting shutdown");
                    controlled_shutdown.send(()).ok();
                }
                Err(std::sync::mpsc::RecvError) => {
                    trace!("shutdown requestor is disconnected (this is normal)");
                }
            };
        });
        // listen for ctrl-c interruupts
        let ctrl_c_shutdown = invoke_shutdown.clone();
        // listener for webserver shutdown
        let webserver_shutdown_listen = invoke_shutdown.subscribe();

        tokio::spawn(async move {
            tokio::signal::ctrl_c().await.unwrap();
            info!("shutting down due to SIGINT (main)");
            ctrl_c_shutdown.send(()).ok();
        });
        // spawn a task to check the pool size.
        //let pool_monitor = pool.clone();
        //tokio::spawn(async move {db::monitor_pool("reader", pool_monitor).await;});

        // Read in the favicon if it exists
        let favicon = settings.info.favicon.as_ref().and_then(|x| {
            info!("reading favicon...");
            file_bytes(x).ok()
        });

        // The metrics, on their own endpoints: `GET /metrics` only.
        let metrics_handler = {
            let registry = registry.clone();
            let metrics = metrics.clone();
            let event_tx = event_tx.clone();
            let settings = settings.clone();
            move |stream: crate::listen::Stream, peer: crate::listen::Peer| {
                let registry = registry.clone();
                let metrics = metrics.clone();
                let event_tx = event_tx.clone();
                let settings = settings.clone();
                async move {
                    let svc = service_fn(move |request: Request<Body>| {
                        let response = if request.uri().path() == "/metrics"
                            && (request.method() == hyper::Method::GET
                                || request.method() == hyper::Method::HEAD)
                        {
                            let text = metrics_text(&registry, &metrics, &event_tx, &settings);
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("Content-Type", "text/plain; version=0.0.4")
                                .body(Body::from(text))
                        } else {
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                        };
                        async move { response }
                    });
                    if let Err(e) = hyper::server::conn::Http::new()
                        .serve_connection(stream, svc)
                        .await
                    {
                        debug!("metrics connection from {}: {}", peer, e);
                    }
                }
            }
        };
        // One HTTP connection (WebSocket upgrades included) per accepted stream, on every
        // endpoint: TCP, Unix socket or named pipe.
        let handler = move |stream: crate::listen::Stream, peer: crate::listen::Peer| {
            let repo = repo.clone();
            // A local client (Unix socket, pipe) has no IP address: the HTTPS front in
            // front of it gives it (`remote_ip_header`).
            let remote_addr = peer
                .ip()
                .unwrap_or_else(|| SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)));
            let bcast = bcast_tx.clone();
            let event = event_tx.clone();
            let payment_tx = payment_tx.clone();
            let stop = invoke_shutdown.clone();
            let settings = settings.clone();
            let favicon = favicon.clone();
            let metrics = metrics.clone();
            async move {
                let svc = service_fn(move |request: Request<Body>| {
                    handle_web_request(
                        request,
                        repo.clone(),
                        settings.clone(),
                        remote_addr,
                        bcast.clone(),
                        event.clone(),
                        payment_tx.clone(),
                        stop.subscribe(),
                        favicon.clone(),
                        metrics.clone(),
                    )
                });
                if let Err(e) = hyper::server::conn::Http::new()
                    .serve_connection(stream, svc)
                    .with_upgrades()
                    .await
                {
                    debug!("connection from {}: {}", peer, e);
                }
            }
        };
        let opts = crate::listen::Options::new("relay");
        let (mut served, report) = crate::listen::serve(&endpoints, &opts, handler.clone()).await;
        if report.bound.is_empty() {
            error!("cannot listen: {}", report.errors.join("; "));
            return;
        }
        info!("listening on {}", report.bound.join(", "));
        let mut current = endpoints;
        let metrics_opts = crate::listen::Options::new("metrics");
        let mut metrics_served = start_metrics(&metrics_endpoints, &metrics_opts, &metrics_handler).await;
        let mut metrics_current = metrics_endpoints;
        // SIGHUP: the configuration file, `RELAY_LISTEN` and `RELAY_METRICS_LISTEN` are read
        // again, and the relay follows a change of where it listens at once, without a
        // restart.
        let mut hangup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .expect("could not define signal");
        let stop = ctrl_c_or_signal(webserver_shutdown_listen);
        tokio::pin!(stop);
        // Key ages of flood control are written every five minutes, and at the end.
        let mut save_keys = tokio::time::interval(Duration::from_secs(300));
        save_keys.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = save_keys.tick() => {
                    tokio::task::spawn_blocking(crate::flood::save).await.ok();
                }
                _ = hangup.recv() => {
                    let network = match Settings::new(&config_file) {
                        Ok(s) => {
                            crate::nip29::reload(&s.nip29);
                            // Flood control: new settings at once, key ages kept.
                            crate::flood::init(
                                &s.flood,
                                s.limits.min_pow_difficulty,
                                &s.database.data_directory,
                            );
                            crate::notoriety::global::init(&s.notoriety, &s.database.data_directory);
                            // The names and the front apply at once.
                            if let Err(e) = crate::front::set(&s) {
                                warn!("SIGHUP: names and front unchanged: {}", e);
                            }
                            s.network
                        }
                        Err(e) => {
                            warn!("SIGHUP: configuration file: {:?}; listening unchanged", e);
                            continue;
                        }
                    };
                    match network.metrics_endpoints() {
                        Err(e) => warn!("SIGHUP: metrics unchanged: {}", e),
                        Ok(wanted) if wanted == metrics_current => {}
                        Ok(wanted) => {
                            if let Some(m) = metrics_served.take() {
                                m.stop().await;
                            }
                            metrics_served = start_metrics(&wanted, &metrics_opts, &metrics_handler).await;
                            if metrics_served.is_none() && !wanted.is_empty() {
                                warn!(
                                    "SIGHUP: back to metrics on {}",
                                    crate::listen::list_text(&metrics_current)
                                );
                                metrics_served =
                                    start_metrics(&metrics_current, &metrics_opts, &metrics_handler).await;
                            } else {
                                metrics_current = wanted;
                            }
                        }
                    }
                    let wanted = match network.endpoints() {
                        Ok(w) => w,
                        Err(e) => {
                            warn!("SIGHUP: listening unchanged: {}", e);
                            continue;
                        }
                    };
                    if wanted == current {
                        info!("SIGHUP: listening unchanged");
                        continue;
                    }
                    served.stop().await;
                    let (next, report) = crate::listen::serve(&wanted, &opts, handler.clone()).await;
                    if report.bound.is_empty() {
                        // Nothing could be taken: the relay goes back to where it listened.
                        warn!(
                            "SIGHUP: cannot listen on {}: {}; back to {}",
                            crate::listen::list_text(&wanted),
                            report.errors.join("; "),
                            crate::listen::list_text(&current)
                        );
                        served = crate::listen::serve(&current, &opts, handler.clone()).await.0;
                    } else {
                        info!("SIGHUP: listening on {}", report.bound.join(", "));
                        served = next;
                        current = wanted;
                    }
                }
            }
        }
        if let Some(m) = metrics_served {
            m.stop().await;
        }
        served.stop().await;
        tokio::task::spawn_blocking(crate::flood::save).await.ok();
    });
    Ok(())
}

/// Serves the metrics on `endpoints`; `None` when there is none, or when none could be
/// taken.
async fn start_metrics<H, F>(
    endpoints: &[crate::listen::Endpoint],
    opts: &crate::listen::Options,
    handler: &H,
) -> Option<crate::listen::Served>
where
    H: Fn(crate::listen::Stream, crate::listen::Peer) -> F + Clone + Send + Sync + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if endpoints.is_empty() {
        info!("metrics: off");
        return None;
    }
    let (served, report) = crate::listen::serve(endpoints, opts, handler.clone()).await;
    if report.bound.is_empty() {
        warn!("metrics: cannot listen: {}", report.errors.join("; "));
        served.stop().await;
        return None;
    }
    info!("metrics on {}", report.bound.join(", "));
    Some(served)
}

/// Nostr protocol messages from a client
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(untagged)]
pub enum NostrMessage {
    /// `EVENT` and  `AUTH` messages
    EventMsg(EventCmd),
    /// A `REQ` message
    SubMsg(Subscription),
    /// A `CLOSE` message
    CloseMsg(CloseCmd),
}

/// Convert Message to `NostrMessage`
fn convert_to_msg(msg: &str, max_bytes: Option<usize>) -> Result<NostrMessage> {
    let parsed_res: Result<NostrMessage> =
        serde_json::from_str(msg).map_err(std::convert::Into::into);
    match parsed_res {
        Ok(m) => {
            if let NostrMessage::SubMsg(_) = m {
                // note; this only prints the first 16k of a REQ and then truncates.
                trace!("REQ: {:?}", msg);
            };
            if let NostrMessage::EventMsg(_) = m {
                if let Some(max_size) = max_bytes {
                    // check length, ensure that some max size is set.
                    if msg.len() > max_size && max_size > 0 {
                        return Err(Error::EventMaxLengthError(msg.len()));
                    }
                }
            }
            Ok(m)
        }
        Err(e) => {
            trace!("proto parse error: {:?}", e);
            trace!("parse error on message: {:?}", msg.trim());
            Err(Error::ProtoParseError)
        }
    }
}

/// Turn a string into a NOTICE message ready to send over a `WebSocket`
fn make_notice_message(notice: &Notice) -> Message {
    let json = match notice {
        Notice::Message(ref msg) => json!(["NOTICE", msg]),
        Notice::EventResult(ref res) => json!(["OK", res.id, res.status.to_bool(), res.msg]),
        Notice::AuthChallenge(ref challenge) => json!(["AUTH", challenge]),
    };

    Message::text(json.to_string())
}

/// Filter fields `min_pow` and `min_key_age` (flood control) on a stored event: the
/// database query does not know them, so they are applied here. The age of the key
/// is taken at the event's `created_at`.
fn stored_flood_filters_pass(result: &db::QueryResult, conn: &conn::ClientConn) -> bool {
    let Some(sub) = conn.subscriptions().get(&result.sub_id) else {
        return true;
    };
    if !sub.has_flood_fields() {
        return true;
    }
    match serde_json::from_str::<Event>(&result.event) {
        Ok(event) => sub.interested_in_stored_event(&event),
        Err(_) => false,
    }
}

fn allowed_to_send(event_str: &str, conn: &conn::ClientConn, settings: &Settings) -> bool {
    // NIP-29: private groups are only sent to their members.
    if !crate::nip29::can_read_json(event_str, conn.auth_pubkey().map(String::as_str)) {
        return false;
    }
    // TODO: pass in kind so that we can avoid deserialization for most events
    if settings.authorization.nip42_dms {
        match serde_json::from_str::<Event>(event_str) {
            Ok(event) => {
                if event.kind == 4 || event.kind == 44 || event.kind == 1059 {
                    match (conn.auth_pubkey(), event.tag_values_by_name("p").first()) {
                        (Some(auth_pubkey), Some(recipient_pubkey)) => {
                            recipient_pubkey == auth_pubkey || &event.pubkey == auth_pubkey
                        }
                        (_, _) => false,
                    }
                } else {
                    true
                }
            }
            Err(_) => false,
        }
    } else {
        true
    }
}

struct ClientInfo {
    remote_ip: String,
    user_agent: Option<String>,
    origin: Option<String>,
}

/// Handle new client connections.  This runs through an event loop
/// for all client communication.
#[allow(clippy::too_many_arguments)]
async fn nostr_server(
    repo: Arc<dyn NostrRepo>,
    client_info: ClientInfo,
    settings: Settings,
    mut ws_stream: WebSocketStream<Upgraded>,
    broadcast: Sender<Event>,
    event_tx: mpsc::Sender<SubmittedEvent>,
    mut shutdown: Receiver<()>,
    metrics: NostrMetrics,
) {
    // the time this websocket nostr server started
    let orig_start = Instant::now();
    // get a broadcast channel for clients to communicate on
    let mut bcast_rx = broadcast.subscribe();
    // Track internal client state
    let mut conn = conn::ClientConn::new(client_info.remote_ip);
    // subscription creation rate limiting
    let mut sub_lim_opt = None;
    let sub_per_min_setting = settings.limits.subscriptions_per_min;
    if let Some(sub_per_min) = sub_per_min_setting {
        if sub_per_min > 0 {
            trace!("Rate limits for sub creation ({}/min)", sub_per_min);
            let quota_time = core::num::NonZeroU32::new(sub_per_min).unwrap();
            let quota = Quota::per_minute(quota_time);
            sub_lim_opt = Some(RateLimiter::direct(quota));
        }
    }
    // Use the remote IP as the client identifier
    let cid = conn.get_client_prefix();
    // Create a channel for receiving query results from the database.
    // we will send out the tx handle to any query we generate.
    // this has capacity for some of the larger requests we see, which
    // should allow the DB thread to release the handle earlier.
    let (query_tx, mut query_rx) = mpsc::channel::<db::QueryResult>(20_000);
    // Events of this connection that wait for their OK. Each holds a
    // permit; with no permit left, a new event is refused at once.
    let max_inflight = settings.limits.max_inflight_events_per_conn.max(1);
    let inflight = Arc::new(tokio::sync::Semaphore::new(max_inflight));
    // Create channel for receiving NOTICEs. It has room for one answer per
    // event in flight, so that no OK is dropped.
    let (notice_tx, mut notice_rx) = mpsc::channel::<Notice>(max_inflight + 128);

    // last time this client sent data (message, ping, etc.)
    let mut last_message_time = Instant::now();

    // ping interval (every 5 minutes)
    let default_ping_dur = Duration::from_secs(settings.network.ping_interval_seconds.into());

    // disconnect after 20 minutes without a ping response or event.
    let max_quiet_time = Duration::from_secs(60 * 20);

    let start = tokio::time::Instant::now() + default_ping_dur;
    let mut ping_interval = tokio::time::interval_at(start, default_ping_dur);

    // maintain a hashmap of a oneshot channel for active subscriptions.
    // when these subscriptions are cancelled, make a message
    // available to the executing query so it knows to stop.
    let mut running_queries: HashMap<String, oneshot::Sender<()>> = HashMap::new();
    // for stats, keep track of how many events the client published,
    // and how many it received from queries.
    let mut client_published_event_count: usize = 0;
    let mut client_received_event_count: usize = 0;

    let unspec = "<unspecified>".to_string();
    info!("new client connection (cid: {}, ip: {:?})", cid, conn.ip());
    let origin = client_info.origin.as_ref().unwrap_or(&unspec);
    let user_agent = client_info.user_agent.as_ref().unwrap_or(&unspec);
    info!(
        "cid: {}, origin: {:?}, user-agent: {:?}",
        cid, origin, user_agent
    );
    if crate::observe::active() {
        crate::observe::emit(crate::observe::Observed::Connect {
            cid: cid.clone(),
            ip: conn.ip().to_owned(),
            origin: client_info.origin.clone(),
            user_agent: client_info.user_agent.clone(),
        });
    }

    // Measure connections
    metrics.connections.inc();
    let mut open = OpenCounts::new(&metrics);

    if settings.authorization.nip42_auth {
        conn.generate_auth_challenge();
        if let Some(challenge) = conn.auth_challenge() {
            ws_stream
                .send(make_notice_message(&Notice::AuthChallenge(
                    challenge.to_string(),
                )))
                .await
                .ok();
        }
    }

    loop {
        tokio::select! {
            _ = shutdown.recv() => {
                metrics.disconnects.with_label_values(&["shutdown"]).inc();
                info!("Close connection down due to shutdown, client: {}, ip: {:?}, connected: {:?}", cid, conn.ip(), orig_start.elapsed());
                // server shutting down, exit loop
                break;
            },
            _ = ping_interval.tick() => {
                // check how long since we talked to client
                // if it has been too long, disconnect
                if last_message_time.elapsed() > max_quiet_time {
                    debug!("ending connection due to lack of client ping response");
                    metrics.disconnects.with_label_values(&["timeout"]).inc();
                    break;
                }
                // Send a ping
                if ws_stream.send(Message::Ping(Vec::new())).await.is_err() {
                    debug!("failed to send ping, closing connection (cid: {})", cid);
                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                    break;
                }
            },
            Some(notice_msg) = notice_rx.recv() => {
                if ws_stream.send(make_notice_message(&notice_msg)).await.is_err() {
                    debug!("failed to send ping, closing connection (cid: {})", cid);
                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                    break;
                }
            },
            Some(query_result) = query_rx.recv() => {
                // database informed us of a query result we asked for
                let subesc = query_result.sub_id.replace('"', "");
                if query_result.event == "EOSE" {
                    let send_str = format!("[\"EOSE\",\"{subesc}\"]");
                    if ws_stream.send(Message::Text(send_str)).await.is_err() {
                        debug!("failed to send message, closing connection (cid: {})", cid);
                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                        break;
                    }
                } else if allowed_to_send(&query_result.event, &conn, &settings)
                    && stored_flood_filters_pass(&query_result, &conn)
                {
                    metrics.sent_events.with_label_values(&["db"]).inc();
                    client_received_event_count += 1;
                    // send a result
                    let send_str = format!("[\"EVENT\",\"{}\",{}]", subesc, &query_result.event);
                    if ws_stream.send(Message::Text(send_str)).await.is_err() {
                        debug!("failed to send message, closing connection (cid: {})", cid);
                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                        break;
                    }
                }
            },
            // TODO: consider logging the LaggedRecv error
            Ok(global_event) = bcast_rx.recv() => {
                let mut should_disconnect = false;
                // an event has been broadcast to all clients
                // first check if there is a subscription for this event.
                for (s, sub) in conn.subscriptions() {
                    if !sub.interested_in_event(&global_event) {
                        continue;
                    }
                    // TODO: serialize at broadcast time, instead of
                    // once for each consumer.
                    if let Ok(event_str) = serde_json::to_string(&global_event) {
                        if allowed_to_send(&event_str, &conn, &settings) {
                            // create an event response and send it
                            trace!("sub match for client: {}, sub: {:?}, event: {:?}",
                               cid, s,
                               global_event.get_event_id_prefix());
                            let subesc = s.replace('"', "");
                            metrics.sent_events.with_label_values(&["realtime"]).inc();
                            if ws_stream.send(Message::Text(format!("[\"EVENT\",\"{subesc}\",{event_str}]"))).await.is_err() {
                                debug!("failed to send message, closing connection (cid: {})", cid);
                                metrics.disconnects.with_label_values(&["send_error"]).inc();
                                should_disconnect = true;
                                break;
                            }
                        }
                    } else {
                        warn!("could not serialize event: {:?}", global_event.get_event_id_prefix());
                    }
                }
                if should_disconnect {
                    break;
                }
            },
            ws_next = ws_stream.next() => {
                // update most recent message time for client
                last_message_time = Instant::now();
                // Consume text messages from the client, parse into Nostr messages.
                let nostr_msg = match ws_next {
                    Some(Ok(Message::Text(m))) => {
                        // Notoriety tokens: answered here, never stored.
                        if let Some(reply) = crate::notoriety::global::handle_text(&m) {
                            if ws_stream.send(Message::Text(reply)).await.is_err() {
                                debug!("failed to send message, closing connection (cid: {})", cid);
                                metrics.disconnects.with_label_values(&["send_error"]).inc();
                                break;
                            }
                            continue;
                        }
                        convert_to_msg(&m,settings.limits.max_event_bytes)
                    },
                    Some(Ok(Message::Binary(_))) => {

                        if ws_stream.send(
                            make_notice_message(&Notice::message("binary messages are not accepted".into()))).await.is_err() {
                            debug!("failed to send notice, closing connection (cid: {})", cid);
                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                            break;
                        }
                        continue;
                    },
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        // get a ping/pong, ignore.  tungstenite will
                        // send responses automatically.
                        continue;
                    },
                    Some(Err(WsError::Capacity(MessageTooLong{size, max_size}))) => {
                        if ws_stream.send(
                            make_notice_message(&Notice::message(format!("message too large ({size} > {max_size})")))).await.is_err() {
                            debug!("failed to send notice, closing connection (cid: {})", cid);
                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                            break;
                        }
                        continue;
                    },
                    None |
                    Some(Ok(Message::Close(_)) |
                         Err(WsError::AlreadyClosed | WsError::ConnectionClosed |
                             WsError::Protocol(tungstenite::error::ProtocolError::ResetWithoutClosingHandshake)))
                        => {
                            debug!("websocket close from client (cid: {}, ip: {:?})",cid, conn.ip());
                            metrics.disconnects.with_label_values(&["normal"]).inc();
                            break;
                        },
                    Some(Err(WsError::Io(e))) => {
                        // IO errors are considered fatal
                        warn!("IO error (cid: {}, ip: {:?}): {:?}", cid, conn.ip(), e);
                        metrics.disconnects.with_label_values(&["error"]).inc();
                        break;
                    }
                    x => {
                        // default condition on error is to close the client connection
                        info!("unknown error (cid: {}, ip: {:?}): {:?} (closing conn)", cid, conn.ip(), x);
                        metrics.disconnects.with_label_values(&["error"]).inc();
                        break;
                    }
                };

                // convert ws_next into proto_next
                match nostr_msg {
                    Ok(NostrMessage::EventMsg(ec)) => {
                        // An EventCmd needs to be validated to be converted into an Event
                        // handle each type of message
                        let evid = ec.event_id().to_owned();
                        let parsed : Result<EventWrapper> = Result::<EventWrapper>::from(ec);
                        match parsed {
                            Ok(WrappedEvent(e)) => {
                                metrics.cmd_event.inc();
                                let id_prefix:String = e.id.chars().take(8).collect();
                                debug!("successfully parsed/validated event: {:?} (cid: {}, kind: {})", id_prefix, cid, e.kind);
                                // check if event is expired
                                if e.is_expired() {
                                    let notice = Notice::invalid(e.id, "The event has already expired");
                                    if ws_stream.send(make_notice_message(&notice)).await.is_err() {
                                        debug!("failed to send notice, closing connection (cid: {})", cid);
                                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                                        break;
                                    }
                                    // check if the event is too far in the future.
                                } else if e.is_valid_timestamp(settings.options.reject_future_seconds) {
                                    // Write this to the database.
                                    let auth_pubkey = conn.auth_pubkey().and_then(|pubkey| hex::decode(pubkey).ok());
                                    if crate::observe::active() {
                                        crate::observe::emit(crate::observe::Observed::Submit {
                                            cid: cid.clone(),
                                            ip: conn.ip().to_owned(),
                                            user_agent: client_info.user_agent.clone(),
                                            auth_pubkey: conn.auth_pubkey().cloned(),
                                            event: e.clone(),
                                        });
                                    }
                                    // Notoriety tokens: a key with a token is braked
                                    // by its level, and flood control does not apply.
                                    let notoriety = crate::notoriety::global::check_event(&e.pubkey, e.kind);
                                    if let crate::notoriety::global::Check::Refuse(msg) = &notoriety {
                                        metrics.flood_refused.with_label_values(&["notoriety"]).inc();
                                        let notice = if msg.starts_with("rate-limited:") {
                                            Notice::rate_limited(e.id.clone(), msg.trim_start_matches("rate-limited: "))
                                        } else {
                                            Notice::EventResult(crate::notice::EventResult {
                                                id: e.id.clone(),
                                                msg: msg.clone(),
                                                status: crate::notice::EventResultStatus::Restricted,
                                            })
                                        };
                                        if ws_stream.send(make_notice_message(&notice)).await.is_err() {
                                            debug!("failed to send notice, closing connection (cid: {})", cid);
                                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                                            break;
                                        }
                                        continue;
                                    }
                                    if let crate::notoriety::global::Check::Accept { send: Some(token) } = &notoriety {
                                        if ws_stream.send(Message::Text(token.clone())).await.is_err() {
                                            debug!("failed to send message, closing connection (cid: {})", cid);
                                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                                            break;
                                        }
                                    }
                                    let with_token = matches!(notoriety, crate::notoriety::global::Check::Accept { .. });
                                    // Flood control: proof of work, limits per key,
                                    // address and channel, flood state of the channel.
                                    if let Err(r) = if with_token { Ok(()) } else { crate::flood::check(&e, conn.ip()) } {
                                        metrics.flood_refused.with_label_values(&[r.reason()]).inc();
                                        if ws_stream.send(make_notice_message(&Notice::flood(e.id.clone(), &r))).await.is_err() {
                                            debug!("failed to send notice, closing connection (cid: {})", cid);
                                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                                            break;
                                        }
                                        continue;
                                    }
                                    // Never wait here: a full queue must not stop
                                    // this connection (no reads, no OK, no
                                    // broadcasts). Refuse at once instead (NIP-01).
                                    let refusal = match inflight.clone().try_acquire_owned() {
                                        Err(_) => Some(("inflight", "too many events waiting for an answer on this connection, try again later")),
                                        Ok(permit) => {
                                            let submit_event = SubmittedEvent {
                                                event: e.clone(),
                                                notice_tx: notice_tx.clone(),
                                                source_ip: conn.ip().to_string(),
                                                origin: client_info.origin.clone(),
                                                user_agent: client_info.user_agent.clone(),
                                                auth_pubkey,
                                                inflight: Some(permit) };
                                            match event_tx.try_send(submit_event) {
                                                Ok(()) => None,
                                                Err(mpsc::error::TrySendError::Full(_)) => Some(("busy", "relay is busy, try again later")),
                                                Err(mpsc::error::TrySendError::Closed(_)) => Some(("closed", "relay is shutting down")),
                                            }
                                        }
                                    };
                                    if let Some((reason, msg)) = refusal {
                                        metrics.rate_limited.with_label_values(&[reason]).inc();
                                        if ws_stream.send(make_notice_message(&Notice::rate_limited(e.id.clone(), msg))).await.is_err() {
                                            debug!("failed to send notice, closing connection (cid: {})", cid);
                                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                                            break;
                                        }
                                    }
                                    client_published_event_count += 1;
                                } else {
                                    info!("client: {} sent a far future-dated event", cid);
                                    if let Some(fut_sec) = settings.options.reject_future_seconds {
                                        let msg = format!("The event created_at field is out of the acceptable range (+{fut_sec}sec) for this relay.");
                                        let notice = Notice::invalid(e.id, &msg);
                                        if ws_stream.send(make_notice_message(&notice)).await.is_err() {
                                            debug!("failed to send notice, closing connection (cid: {})", cid);
                                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                                            break;

                                        }
                                    }
                                }
                            },
                            Ok(WrappedAuth(event)) => {
                                metrics.cmd_auth.inc();
                                if settings.authorization.nip42_auth {
                                    let id_prefix:String = event.id.chars().take(8).collect();
                                    debug!("successfully parsed auth: {:?} (cid: {})", id_prefix, cid);
                                    match &settings.info.relay_url {
                                        None => {
                                            error!("AUTH command received, but relay_url is not set in the config file (cid: {})", cid);
                                        },
                                        Some(relay) => {
                                            match conn.authenticate(&event, relay) {
                                                Ok(_) => {
                                                    let pubkey = match conn.auth_pubkey() {
                                                        Some(k) => k.chars().take(8).collect(),
                                                        None => "<unspecified>".to_string(),
                                                    };
                                                    info!("client is authenticated: (cid: {}, pubkey: {:?})", cid, pubkey);
                                                    if let Some(k) = conn.auth_pubkey() {
                                                        crate::nip29::signed_in(k);
                                                    }
                                                    // Send OK message to confirm successful authentication (NIP-42)
                                                    if ws_stream.send(make_notice_message(&Notice::saved(event.id))).await.is_err() {
                                                        debug!("failed to send notice, closing connection (cid: {})", cid);
                                                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                                                        break;
                                                    }
                                                },
                                                Err(e) => {
                                                    info!("authentication error: {} (cid: {})", e, cid);
                                                    if ws_stream.send(make_notice_message(&Notice::restricted(event.id, format!("authentication error: {e}").as_str()))).await.is_err() {
                                                        debug!("failed to send notice, closing connection (cid: {})", cid);
                                                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                                                        break;
                                                    }
                                                },
                                            }
                                        }
                                    }
                                } else {
                                    let e = CommandUnknownError;
                                    info!("client sent an invalid event (cid: {})", cid);
                                    if ws_stream.send(make_notice_message(&Notice::invalid(evid, &format!("{e}")))).await.is_err() {
                                        debug!("failed to send notice, closing connection (cid: {})", cid);
                                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                                        break;
                                    }
                                }
                            },
                            Err(e) => {
                                metrics.cmd_event.inc();
                                info!("client sent an invalid event (cid: {})", cid);
                                if ws_stream.send(make_notice_message(&Notice::invalid(evid, &format!("{e}")))).await.is_err() {
                                    debug!("failed to send notice, closing connection (cid: {})", cid);
                                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                                    break;
                                }
                            }
                        }
                    },
                    Ok(NostrMessage::SubMsg(s)) => {
                        debug!("subscription requested (cid: {}, sub: {:?})", cid, s.id);
                        if crate::observe::active() {
                            crate::observe::emit(crate::observe::Observed::Req {
                                cid: cid.clone(),
                                ip: conn.ip().to_owned(),
                                sub_id: s.id.clone(),
                                filters: serde_json::to_value(&s.filters).unwrap_or_default(),
                            });
                        }
                        // subscription handling consists of:
                        // * check for rate limits
                        // * registering the subscription so future events can be matched
                        // * making a channel to cancel to request later
                        // * sending a request for a SQL query
                        // Do nothing if the sub already exists.
                        if conn.has_subscription(&s) {
                            info!("client sent duplicate subscription, ignoring (cid: {}, sub: {:?})", cid, s.id);
                        } else {
                            metrics.cmd_req.inc();
                            // Over the limit, refuse this REQ at once (NIP-01
                            // CLOSED). Waiting here stopped the whole
                            // connection: no OK, no events, no pings.
                            if sub_lim_opt.as_ref().is_some_and(|lim| lim.check().is_err()) {
                                metrics.rate_limited.with_label_values(&["subscription_limit"]).inc();
                                let closed = json!(["CLOSED", s.id, "rate-limited: too many subscriptions created, try again later"]);
                                if ws_stream.send(Message::Text(closed.to_string())).await.is_err() {
                                    debug!("failed to send message, closing connection (cid: {})", cid);
                                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                                    break;
                                }
                                continue
                            }
                            if settings.limits.limit_scrapers && s.is_scraper() {
                                info!("subscription was scraper, ignoring (cid: {}, sub: {:?})", cid, s.id);
                                if ws_stream.send(Message::Text(format!("[\"EOSE\",\"{}\"]", s.id))).await.is_err() {
                                    debug!("failed to send message, closing connection (cid: {})", cid);
                                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                                    break;
                                }
                                continue
                            }
                            if crate::nip29::needs_auth(&s, conn.auth_pubkey().map(String::as_str)) {
                                let closed = json!(["CLOSED", s.id, "auth-required: this group is for its members (NIP-42)"]);
                                if ws_stream.send(Message::Text(closed.to_string())).await.is_err() {
                                    metrics.disconnects.with_label_values(&["send_error"]).inc();
                                    break;
                                }
                                continue
                            }
                            let (abandon_query_tx, abandon_query_rx) = oneshot::channel::<()>();
                            match conn.subscribe(s.clone()) {
                                Ok(()) => {
                                    open.set_subscriptions(conn.subscriptions().len());
                                    // when we insert, if there was a previous query running with the same name, cancel it.
                                    if let Some(previous_query) = running_queries.insert(s.id.clone(), abandon_query_tx) {
                                        previous_query.send(()).ok();
                                    }
                                    if s.needs_historical_events() {
                                        // start a database query.  this spawns a blocking database query on a worker thread.
                                        repo.query_subscription(s, cid.clone(), query_tx.clone(), abandon_query_rx).await.ok();
                                    }
                                },
                                Err(e) => {
                                    info!("Subscription error: {} (cid: {}, sub: {:?})", e, cid, s.id);
                                    if ws_stream.send(make_notice_message(&Notice::message(format!("Subscription error: {e}")))).await.is_err() {
                                        debug!("failed to send notice, closing connection (cid: {})", cid);
                                        metrics.disconnects.with_label_values(&["send_error"]).inc();
                                        break;

                                    }
                                }
                            }
                        }
                    },
                    Ok(NostrMessage::CloseMsg(cc)) => {
                        // closing a request simply removes the subscription.
                        let parsed : Result<Close> = Result::<Close>::from(cc);
                        if let Ok(c) = parsed {
                            metrics.cmd_close.inc();
                            // check if a query is currently
                            // running, and remove it if so.
                            let stop_tx = running_queries.remove(&c.id);
                            if let Some(tx) = stop_tx {
                                tx.send(()).ok();
                            }
                            // stop checking new events against
                            // the subscription
                            conn.unsubscribe(&c);
                            open.set_subscriptions(conn.subscriptions().len());
                        } else {
                            info!("invalid command ignored");
                            if ws_stream.send(make_notice_message(&Notice::message("could not parse command".into()))).await.is_err() {
                                debug!("failed to send notice, closing connection (cid: {})", cid);
                                metrics.disconnects.with_label_values(&["send_error"]).inc();
                                break;
                            }
                        }
                    },
                    Err(Error::ConnError) => {
                        debug!("got connection close/error, disconnecting cid: {}, ip: {:?}",cid, conn.ip());
                        break;
                    }
                    Err(Error::EventMaxLengthError(s)) => {
                        info!("client sent command larger ({} bytes) than max size (cid: {})", s, cid);
                        if ws_stream.send(make_notice_message(&Notice::message("event exceeded max size".into()))).await.is_err() {
                            debug!("failed to send notice, closing connection (cid: {})", cid);
                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                            break;
                        }
                    },
                    Err(Error::ProtoParseError) => {
                        info!("client sent command that could not be parsed (cid: {})", cid);
                        if ws_stream.send(make_notice_message(&Notice::message("could not parse command".into()))).await.is_err() {
                            debug!("failed to send notice, closing connection (cid: {})", cid);
                            metrics.disconnects.with_label_values(&["send_error"]).inc();
                            break;
                        }
                    },
                    Err(e) => {
                        info!("got non-fatal error from client (cid: {}, error: {:?}", cid, e);
                    },
                }
            },
        }
    }
    // connection cleanup - ensure any still running queries are terminated.
    for (_, stop_tx) in running_queries {
        stop_tx.send(()).ok();
    }
    if crate::observe::active() {
        crate::observe::emit(crate::observe::Observed::Disconnect {
            cid: cid.clone(),
            ip: conn.ip().to_owned(),
            sent: client_published_event_count,
            received: client_received_event_count,
        });
    }
    info!(
        "stopping client connection (cid: {}, ip: {:?}, sent: {} events, recv: {} events, connected: {:?})",
        cid,
        conn.ip(),
        client_published_event_count,
        client_received_event_count,
        orig_start.elapsed()
    );
}

#[derive(Clone)]
pub struct NostrMetrics {
    pub query_sub: Histogram,        // response time of successful subscriptions
    pub query_db: Histogram,         // individual database query execution time
    pub db_connections: IntGauge,    // database connections in use
    pub write_events: Histogram,     // response time of event writes
    pub sent_events: IntCounterVec,  // count of events sent to clients
    pub connections: IntCounter,     // count of websocket connections
    pub disconnects: IntCounterVec,  // client disconnects
    pub query_aborts: IntCounterVec, // count of queries aborted by server
    pub cmd_req: IntCounter,         // count of REQ commands received
    pub cmd_event: IntCounter,       // count of EVENT commands received
    pub cmd_close: IntCounter,       // count of CLOSE commands received
    pub cmd_auth: IntCounter,        // count of AUTH commands received
    pub rate_limited: IntCounterVec, // count of events refused with rate-limited, by reason
    pub connections_open: IntGauge,  // client connections open now
    pub subscriptions_open: IntGauge, // subscriptions open now
    pub event_queue: IntGauge,       // events waiting in the persist queue (read at scrape)
    pub event_queue_max: IntGauge,   // size of the persist queue
    pub db_bytes: IntGauge,          // size of the SQLite files (read at scrape)
    pub nip29_groups: IntGauge,      // NIP-29 groups (read at scrape)
    pub flood_refused: IntCounterVec, // events refused by flood control, by reason
    pub flood_channels: IntGauge,    // channels in flood state (read at scrape)
    pub flood_keys: IntGauge,        // keys whose age is kept (read at scrape)
    pub notoriety_rows: IntGauge,    // rows of the notoriety rate list (read at scrape)
    pub notoriety_spent: IntGauge,   // numbers of the notoriety spent list (read at scrape)
    pub notoriety_bytes: IntGauge,   // estimated memory of both lists (read at scrape)
}

/// Counts one open connection and its subscriptions, and takes them off when the
/// connection ends, whatever way it ends.
struct OpenCounts {
    connections: IntGauge,
    subscriptions: IntGauge,
    mine: i64,
}

impl OpenCounts {
    fn new(m: &NostrMetrics) -> Self {
        m.connections_open.inc();
        OpenCounts {
            connections: m.connections_open.clone(),
            subscriptions: m.subscriptions_open.clone(),
            mine: 0,
        }
    }

    /// The connection has `n` subscriptions now.
    fn set_subscriptions(&mut self, n: usize) {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        self.subscriptions.add(n - self.mine);
        self.mine = n;
    }
}

impl Drop for OpenCounts {
    fn drop(&mut self) {
        self.connections.dec();
        self.subscriptions.sub(self.mine);
    }
}

/// The text of `/metrics`: the gauges read at this moment, then every metric.
fn metrics_text(
    registry: &Registry,
    metrics: &NostrMetrics,
    event_tx: &tokio::sync::mpsc::Sender<SubmittedEvent>,
    settings: &Settings,
) -> Vec<u8> {
    let max = event_tx.max_capacity();
    let queued = max.saturating_sub(event_tx.capacity());
    metrics
        .event_queue
        .set(i64::try_from(queued).unwrap_or(i64::MAX));
    metrics
        .event_queue_max
        .set(i64::try_from(max).unwrap_or(i64::MAX));
    if settings.database.engine == "sqlite" && !settings.database.in_memory {
        let dir = Path::new(&settings.database.data_directory);
        let bytes: u64 = [DB_FILE, "nostr.db-wal", "nostr.db-shm"]
            .iter()
            .filter_map(|f| std::fs::metadata(dir.join(f)).ok())
            .map(|m| m.len())
            .sum();
        metrics
            .db_bytes
            .set(i64::try_from(bytes).unwrap_or(i64::MAX));
    }
    metrics
        .nip29_groups
        .set(i64::try_from(crate::nip29::group_count()).unwrap_or(i64::MAX));
    metrics
        .flood_channels
        .set(i64::try_from(crate::flood::flood_channel_count()).unwrap_or(i64::MAX));
    metrics
        .flood_keys
        .set(i64::try_from(crate::flood::key_count()).unwrap_or(i64::MAX));
    let (rows, spent, bytes) = crate::notoriety::global::stats();
    for (g, v) in [
        (&metrics.notoriety_rows, rows),
        (&metrics.notoriety_spent, spent),
        (&metrics.notoriety_bytes, bytes),
    ] {
        g.set(i64::try_from(v).unwrap_or(i64::MAX));
    }
    let mut buffer = vec![];
    TextEncoder::new()
        .encode(&registry.gather(), &mut buffer)
        .ok();
    buffer
}
