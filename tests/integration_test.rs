use anyhow::Result;
use futures::SinkExt;
use futures::StreamExt;
use std::thread;
use std::time::Duration;
use tokio_tungstenite::connect_async;
use tracing::info;
mod common;

#[tokio::test]
async fn start_and_stop() -> Result<()> {
    // this will be the common pattern for acquiring a new relay:
    // start a fresh relay, on a port to-be-provided back to us:
    let relay = common::start_relay()?;
    // wait for the relay's webserver to start up and deliver a page:
    common::wait_for_healthy_relay(&relay).await?;
    let port = relay.port;
    // just make sure we can startup and shut down.
    // if we send a shutdown message before the server is listening,
    // we will get a SendError.  Keep sending until someone is
    // listening.
    loop {
        let shutdown_res = relay.shutdown_tx.send(());
        match shutdown_res {
            Ok(()) => {
                break;
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    // wait for relay to shutdown
    let thread_join = relay.handle.join();
    assert!(thread_join.is_ok());
    // assert that port is now available.
    assert!(common::port_is_available(port));
    Ok(())
}

#[tokio::test]
async fn relay_home_page() -> Result<()> {
    // get a relay and wait for startup...
    let relay = common::start_relay()?;
    common::wait_for_healthy_relay(&relay).await?;
    // tell relay to shutdown
    let _res = relay.shutdown_tx.send(());
    Ok(())
}

//#[tokio::test]
// Still inwork
#[allow(dead_code)]
async fn publish_test() -> Result<()> {
    // get a relay and wait for startup
    let relay = common::start_relay()?;
    common::wait_for_healthy_relay(&relay).await?;
    // open a non-secure websocket connection.
    let (mut ws, _res) = connect_async(format!("ws://localhost:{}", relay.port)).await?;
    // send a simple pre-made message
    let simple_event = r#"["EVENT", {"content": "hello world","created_at": 1691239763,
      "id":"f3ce6798d70e358213ebbeba4886bbdfacf1ecfd4f65ee5323ef5f404de32b86",
      "kind": 1,
      "pubkey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "sig": "30ca29e8581eeee75bf838171dec818af5e6de2b74f5337de940f5cc91186534c0b20d6cf7ad1043a2c51dbd60b979447720a471d346322103c83f6cb66e4e98",
      "tags": []}]"#;
    ws.send(simple_event.into()).await?;
    // get response from server, confirm it is an array with first element "OK"
    let event_confirm = ws.next().await;
    ws.close(None).await?;
    info!("event confirmed: {:?}", event_confirm);
    // open a new connection, and wait for some time to get the event.
    let (mut sub_ws, _res) = connect_async(format!("ws://localhost:{}", relay.port)).await?;
    let event_sub = r#"["REQ", "simple", {}]"#;
    sub_ws.send(event_sub.into()).await?;
    // read from subscription
    let _ws_next = sub_ws.next().await;
    let _res = relay.shutdown_tx.send(());
    Ok(())
}

/// The metrics are only on their own endpoint, chosen by the administrator.
#[tokio::test]
async fn metrics_are_only_on_their_own_endpoint() -> Result<()> {
    let mport = common::get_available_port().unwrap();
    let relay = common::start_relay_with(|s, _| {
        s.network.metrics_listen = Some(format!("127.0.0.1:{mport}"));
    })?;
    common::wait_for_healthy_relay(&relay).await?;
    let client = hyper::Client::new();
    let public = client
        .get(format!("http://127.0.0.1:{}/metrics", relay.port).parse()?)
        .await?;
    assert_ne!(public.status(), hyper::StatusCode::OK);
    let mut text = String::new();
    for _ in 0..100 {
        if let Ok(r) = client
            .get(format!("http://127.0.0.1:{mport}/metrics").parse()?)
            .await
        {
            assert_eq!(r.status(), hyper::StatusCode::OK);
            text = String::from_utf8(hyper::body::to_bytes(r.into_body()).await?.to_vec())?;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for name in [
        "nostr_relay_build_info{",
        "nostr_connections_open ",
        "nostr_subscriptions_open ",
        "nostr_event_queue ",
        "nostr_event_queue_max ",
        "nostr_nip29_groups ",
    ] {
        assert!(text.contains(name), "{name} missing in:\n{text}");
    }
    // An open WebSocket and its subscription are counted, and no more once closed.
    let fetch = |client: hyper::Client<hyper::client::HttpConnector>| async move {
        let r = client
            .get(format!("http://127.0.0.1:{mport}/metrics").parse().unwrap())
            .await
            .unwrap();
        String::from_utf8(hyper::body::to_bytes(r.into_body()).await.unwrap().to_vec()).unwrap()
    };
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{}", relay.port)).await?;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        r#"["REQ","m",{"kinds":[1]}]"#.into(),
    ))
    .await?;
    let _eose = ws.next().await;
    let text = fetch(client.clone()).await;
    assert!(text.contains("nostr_connections_open 1\n"), "{text}");
    assert!(text.contains("nostr_subscriptions_open 1\n"), "{text}");
    ws.close(None).await?;
    let mut closed = false;
    for _ in 0..100 {
        let text = fetch(client.clone()).await;
        if text.contains("nostr_connections_open 0\n")
            && text.contains("nostr_subscriptions_open 0\n")
        {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed);
    let other = client
        .get(format!("http://127.0.0.1:{mport}/").parse()?)
        .await?;
    assert_eq!(other.status(), hyper::StatusCode::NOT_FOUND);
    relay.shutdown_tx.send(()).ok();
    Ok(())
}
