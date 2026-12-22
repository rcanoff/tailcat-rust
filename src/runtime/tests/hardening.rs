use super::*;

// Capture what the actor would send to the relay without waiting for network timing.
async fn registration() -> (Actor, Identity, mpsc::Receiver<derp::Outbound>) {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut actor, _handle) = Actor::new(
        Identity::generate(),
        region,
        Some(ServerConfig {
            preshared_key: Some([19; 32].into()),
            admission: Admission::Any,
            ..Default::default()
        }),
        None,
        Route::new(UdpMode::Auto, None, false),
        TcpBufferSize::KiB128,
    )
    .await
    .unwrap();
    let (outbound, mut frames) = mpsc::channel(8);
    actor.relay.outgoing = outbound;
    let peer = Identity::generate();
    let registration = protocol::encode_meow_ping(&peer.public(), &peer.discovery_key());
    actor.incoming(peer.public(), &registration, None).await;
    assert!(
        matches!(frames.try_recv(), Ok(derp::Outbound::Packet(key, frame, ..))
        if key == peer.public() && protocol::is_meowed_packet(&frame))
    );
    actor.network.v4.as_ref().unwrap().writable().await.unwrap();
    (actor, peer, frames)
}

#[tokio::test]
async fn registration_alone_never_advertises_endpoints() {
    let (mut actor, peer, frames) = registration().await;
    actor.advertise();
    assert!(frames.is_empty());
    assert_eq!(actor.paths.get(peer.public_key()), Some(Path::Relay));
    assert!(actor.probes.is_empty());
    // Re-registering does not renew an unverified peer's place in the table.
    let created = actor.peers[&peer.public()].last_seen;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    actor.add_peer(peer.public(), peer.discovery_key()).await;
    assert_eq!(created, actor.peers[&peer.public()].last_seen);
}

#[tokio::test]
async fn only_proven_transport_releases_the_latest_candidates() {
    let (mut actor, peer, mut frames) = registration().await;
    let key = peer.public();
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let latest = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for socket in [&first, &latest] {
        let payload = protocol::encode_call_me_maybe(&[socket.local_addr().unwrap()]);
        let message = seal_disco(&peer, &actor.key.discovery_key(), &payload).unwrap();
        actor.incoming(key, &message, None).await;
    }
    assert!(actor.probes.is_empty());
    let mut tunnel = Tunn::new(
        peer.0.into(),
        actor.key.public().into(),
        Some([19; 32]),
        Some(25),
        1,
        None,
    );
    let mut buf = [0; 2048];
    let TunnResult::WriteToNetwork(init) = tunnel.format_handshake_initiation(&mut buf, false)
    else {
        panic!("expected a handshake");
    };
    actor.incoming(key, init, None).await;
    let derp::Outbound::Packet(_, response, ..) = frames.try_recv().unwrap() else {
        panic!("expected a response");
    };
    assert!(frames.is_empty() && actor.probes.is_empty());
    let TunnResult::WriteToNetwork(proof) = tunnel.decapsulate(None, &response, &mut buf) else {
        panic!("expected transport confirmation");
    };
    actor.incoming(key, proof, None).await;
    assert_eq!(actor.probes.len(), 1);
    assert_eq!(
        actor.probes.keys().next().unwrap().1,
        latest.local_addr().unwrap()
    );
    let mut advertisements = 0;
    while let Ok(derp::Outbound::Packet(_, frame, ..)) = frames.try_recv() {
        if frame.starts_with(DISCO_MAGIC) {
            let (_, payload) = open_disco(&peer, &frame).unwrap();
            assert_eq!(payload[0], 3);
            advertisements += 1;
        }
    }
    assert_eq!(advertisements, 1);

    // A packet from an idle tunnel established on the old network is not
    // proof on the new network, even if it had not yet been delivered.
    let TunnResult::WriteToNetwork(old) = tunnel.encapsulate(&[], &mut buf) else {
        panic!("expected an established tunnel");
    };
    actor.rebind().await.unwrap();
    actor.incoming(key, old, None).await;
    assert!(!actor.peers[&key].verified);
    assert!(actor.probes.is_empty());
    assert!(frames.is_empty());
}

#[tokio::test]
async fn a_full_unproven_registry_admits_a_fresh_identity() {
    let (mut actor, first, _frames) = registration().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 1..MAX_PEERS {
        let peer = Identity::generate();
        actor.add_peer(peer.public(), peer.discovery_key()).await;
    }
    let next = Identity::generate();
    actor.add_peer(next.public(), next.discovery_key()).await;
    assert_eq!(actor.peers.len(), MAX_PEERS);
    assert_eq!(actor.paths.get(next.public_key()), Some(Path::Relay));
    assert_eq!(actor.paths.get(first.public_key()), None);
}

#[tokio::test]
async fn passive_handshake_releases_capacity_before_the_outbound_dial_deadline() {
    let (mut client, mut server, _listener, mut dial) = pending_tcp().await;
    client.device.incoming.clear(); // Keep the outbound SYN unanswered.
    for actor in [&mut client, &mut server] {
        actor.links[0].started -= Duration::from_secs(5);
        actor.poll_tcp(SmolInstant::from_millis(5));
    }
    assert_eq!(server.slots.available_permits(), MAX_CONNECTIONS);
    assert_eq!(server.listeners[&1234].tx.capacity(), ACCEPT_BACKLOG);
    assert_eq!(client.slots.available_permits(), MAX_CONNECTIONS - 1);
    assert!(client.links[0].pending.is_some());
    client.links[0].started -= Duration::from_secs(15);
    client.poll_tcp(SmolInstant::from_millis(6));
    assert!(matches!(dial.try_recv(), Ok(Err(Error::TimedOut))));
    assert_eq!(client.slots.available_permits(), MAX_CONNECTIONS);
}

#[tokio::test]
async fn pre_dial_discovery_establishes_transport_without_opening_a_service() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let server = Server::start(ServerConfig {
        region: Some(region),
        admission: Admission::Any,
        ..Default::default()
    })
    .await
    .unwrap();
    let identity = Identity::generate();
    for attempt in 0..2 {
        let mut config = ClientConfig::new(server.address()).approve_embedded();
        config.identity = identity.clone();
        let client = Client::connect(config).await.unwrap();
        client.disco_ping().await.unwrap();
        if attempt == 0 {
            client.network_changed().await.unwrap();
            client.disco_ping().await.unwrap();
            server.network_changed().await.unwrap();
            assert!(
                server.status().await.unwrap().peers[0]
                    .handshake_age
                    .is_none()
            );
            client.disco_ping().await.unwrap();
        }
        for endpoint in [
            server.status().await.unwrap(),
            client.status().await.unwrap(),
        ] {
            assert_eq!(endpoint.active_tcp_connections, 0);
            assert!(endpoint.peers[0].handshake_age.is_some());
        }
        client.close().await.unwrap();
    }
    server.close().await.unwrap();
}

#[tokio::test]
async fn pre_dial_discovery_recovers_lost_registration_and_delayed_authentication() {
    async fn deliver(from: &Actor, frames: &mut mpsc::Receiver<derp::Outbound>, to: &mut Actor) {
        while let Ok(derp::Outbound::Packet(dest, frame, ..)) = frames.try_recv() {
            assert!(dest == to.key.public());
            to.incoming(from.key.public(), &frame, None).await;
        }
    }

    async fn retry(client: &mut Actor) {
        client.pings[0].sent -= Duration::from_secs(1);
        client.last_timers -= TUNNEL_TICK;
        client.tick().await;
    }

    let (mut server, identity, mut responses) = registration().await;
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut client, _handle) = Actor::new(
        identity,
        region,
        None,
        Some(ConnInfo {
            server_public: server.key.public(),
            server_disco_public: Some(server.key.discovery_key()),
            preshared_key: server.preshared_key.clone(),
            ..Default::default()
        }),
        Route::new(UdpMode::StunOnly, None, false),
        TcpBufferSize::KiB128,
    )
    .await
    .unwrap();
    let (outbound, mut requests) = mpsc::channel(8);
    client.relay.outgoing = outbound;

    // Lose the registration made at connect, then lose it again on a client-only rebind.
    for rebind in [false, true] {
        server.retire_peer(client.key.public_key()).await;
        if rebind {
            client.rebind().await.unwrap();
            client.last_registration -= Duration::from_secs(2);
        }
        let (result, mut done) = oneshot::channel();
        client
            .command(Command::Ping {
                disco: true,
                result,
            })
            .await;
        deliver(&client, &mut requests, &mut server).await;
        deliver(&server, &mut responses, &mut client).await;
        retry(&mut client).await;
        deliver(&client, &mut requests, &mut server).await;
        deliver(&server, &mut responses, &mut client).await;
        assert!(done.try_recv().unwrap().unwrap().endpoint.is_none());
    }

    // The client still trusts the server. Its first discovery and the retry
    // sent alongside the new handshake both arrive before transport proof.
    server.rebind().await.unwrap();
    let (result, mut done) = oneshot::channel();
    client
        .command(Command::Ping {
            disco: true,
            result,
        })
        .await;
    client.last_registration -= Duration::from_secs(2);
    retry(&mut client).await;
    deliver(&client, &mut requests, &mut server).await;
    assert!(!server.peers[&client.key.public()].verified);

    // Deliver the response after another retry interval. The next request
    // must follow the proof without an intervening handshake resetting it.
    client.last_registration -= Duration::from_secs(2);
    deliver(&server, &mut responses, &mut client).await;
    retry(&mut client).await;
    deliver(&client, &mut requests, &mut server).await;
    deliver(&server, &mut responses, &mut client).await;
    assert!(done.try_recv().unwrap().unwrap().endpoint.is_none());
}

#[tokio::test]
async fn matching_discovery_metadata_cannot_transfer_path_ownership() {
    let (mut actor, peer, _frames) = registration().await;
    let other = Identity::generate();
    actor.add_peer(other.public(), peer.discovery_key()).await;
    // Simulate two admitted records in the registry. A disposable local socket
    // is the only possible destination; no peer identity is sent off-host.
    for entry in actor.peers.values_mut() {
        entry.verified = true;
    }
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sink.local_addr().unwrap();
    let mut ping = vec![1, 0];
    ping.extend_from_slice(&[0; 12]);
    ping.extend_from_slice(&peer.public());
    let frame = seal_disco(&peer, &actor.key.discovery_key(), &ping).unwrap();
    actor.udp_packet(&frame, addr).await;
    assert_eq!(actor.probes.len(), 1);
    let (&(owner, target), probe) = actor.probes.iter().next().unwrap();
    assert_eq!((owner, target), (peer.public(), addr));
    let mut pong = vec![2, 0];
    pong.extend_from_slice(&probe.txid);
    pong.extend_from_slice(&[0; 18]);
    let response = seal_disco(&peer, &actor.key.discovery_key(), &pong).unwrap();
    actor.udp_packet(&response, addr).await;
    assert_eq!(actor.paths.get(peer.public_key()), Some(Path::Direct(addr)));
    assert_eq!(actor.paths.get(other.public_key()), Some(Path::Relay));
    assert!(
        actor.peers[&other.public()]
            .candidates
            .addresses()
            .next()
            .is_none()
    );

    // A previous ping is not evidence for a new, ambiguous transaction.
    actor.paths.set(peer.public_key(), None);
    actor.probe(peer.public(), addr, false);
    let fresh = &actor.probes[&(peer.public(), addr)];
    pong[2..14].copy_from_slice(&fresh.txid);
    let response = seal_disco(&peer, &actor.key.discovery_key(), &pong).unwrap();
    actor.udp_packet(&response, addr).await;
    assert_eq!(actor.paths.get(peer.public_key()), Some(Path::Relay));
    assert_eq!(actor.paths.get(other.public_key()), Some(Path::Relay));
}

#[tokio::test]
async fn shared_discovery_challenges_cannot_outlive_conflicting_ownership() {
    let (mut actor, peer, _frames) = registration().await;
    let other = Identity::generate();
    let unrelated = Identity::generate();
    actor.add_peer(other.public(), peer.discovery_key()).await;
    actor
        .add_peer(unrelated.public(), unrelated.discovery_key())
        .await;
    for entry in actor.peers.values_mut() {
        entry.verified = true;
    }
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sink.local_addr().unwrap();
    let pong = |actor: &Actor, owner: &Identity| {
        let mut data = vec![2, 0];
        data.extend_from_slice(&actor.probes[&(owner.public(), addr)].txid);
        data.extend_from_slice(&[0; 18]);
        seal_disco(owner, &actor.key.discovery_key(), &data).unwrap()
    };
    actor.probe(unrelated.public(), addr, false);
    let independent = pong(&actor, &unrelated);

    // A conflicting node ping cancels even a previously bound challenge.
    actor.probe(peer.public(), addr, true);
    let mut ping = vec![1, 0];
    ping.extend_from_slice(&[0; 12]);
    ping.extend_from_slice(&other.public());
    let frame = seal_disco(&peer, &actor.key.discovery_key(), &ping).unwrap();
    actor.udp_packet(&frame, addr).await;
    assert!(!actor.probes.contains_key(&(peer.public(), addr)));

    // Losing the competing verified record must not disambiguate a pending pong.
    for revoke in [false, true] {
        actor.peers.get_mut(&other.public()).unwrap().verified = true;
        actor.probe(peer.public(), addr, false);
        let delayed = pong(&actor, &peer);
        if revoke {
            actor.retire_peer(other.public_key()).await;
        } else {
            let mut wg = fresh_tunnel(&other, actor.key.public(), actor.preshared_key.as_ref(), 1);
            let mut buf = [0; 256];
            let TunnResult::WriteToNetwork(init) = wg.format_handshake_initiation(&mut buf, false)
            else {
                panic!("expected a handshake");
            };
            actor.incoming(other.public(), init, None).await;
            assert!(!actor.peers[&other.public()].verified);
        }
        actor.udp_packet(&delayed, addr).await;
        assert_eq!(actor.paths.get(peer.public_key()), Some(Path::Relay));
    }
    actor.udp_packet(&independent, addr).await;
    assert_eq!(
        actor.paths.get(unrelated.public_key()),
        Some(Path::Direct(addr))
    );
}

#[tokio::test]
async fn peer_probes_obey_the_local_filter_and_share_one_budget() {
    let (mut actor, peer, _frames) = registration().await;
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sink.local_addr().unwrap();
    let key = peer.public();
    actor.peers.get_mut(&key).unwrap().verified = true;
    actor.block_local_probes = true;
    let payload = protocol::encode_call_me_maybe(&[addr]);
    let message = seal_disco(&peer, &actor.key.discovery_key(), &payload).unwrap();
    actor.incoming(key, &message, None).await;
    assert!(actor.peers[&key].candidates.addresses().next().is_none());
    assert!(actor.probes.is_empty());
    actor.block_local_probes = false;
    tokio::time::pause();
    actor.incoming(key, &message, None).await;
    assert_eq!(actor.probes.len(), 1);
    // Completing a batch must not replenish the per-peer rate allowance.
    for _ in 1..MAX_CANDIDATES {
        actor.probes.clear();
        actor.incoming(key, &message, None).await;
        assert_eq!(actor.probes.len(), 1);
    }
    actor.probes.clear();
    actor.incoming(key, &message, None).await;
    assert!(actor.probes.is_empty());
    tokio::time::advance(PROBE_TTL).await;
    actor.incoming(key, &message, None).await;
    assert_eq!(actor.probes.len(), 1);
}
