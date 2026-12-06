use crate::common::*;
use crate::peer::*;
use crate::session_relays;
use crate::webrtc_signaling::{self, Outbound, Routes};
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex, Semaphore},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

const REG_TIMEOUT: i64 = 30_000;
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
    Queued(Outbound),
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
const MAX_RELAY_UUID_LEN: usize = 128;
const DIRECT_REQUIRED: &str = "Direct connection required by server";
const DIRECT_UNAVAILABLE: &str = "Direct connection unavailable in direct-only mode";

fn punch_failure(reason: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_response(PunchHoleResponse {
        other_failure: reason.into(),
        ..Default::default()
    });
    msg
}

fn relay_refusal(reason: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_relay_response(RelayResponse {
        refuse_reason: reason.into(),
        ..Default::default()
    });
    msg
}

// Older controlled peers can attach relay credentials to a valid direct answer.
fn apply_direct_policy(mut msg: RendezvousMessage, direct_only: bool) -> RendezvousMessage {
    if !direct_only {
        return msg;
    }
    match msg.union.as_mut() {
        Some(rendezvous_message::Union::PunchHoleResponse(answer)) => answer.relay_server.clear(),
        Some(rendezvous_message::Union::RelayResponse(answer)) => {
            if answer.webrtc_sdp_answer.is_empty() && !valid_v6_candidate(&answer.socket_addr_v6) {
                return relay_refusal(DIRECT_UNAVAILABLE);
            }
            answer.uuid.clear();
            answer.relay_server.clear();
        }
        _ => {}
    }
    msg
}

fn same_public_ipv4(a: SocketAddr, b: SocketAddr) -> bool {
    matches!(try_into_v4(a), SocketAddr::V4(v4) if crate::mapping_observer::SharedEgress::public(*v4.ip())
        && try_into_v4(b).ip() == std::net::IpAddr::V4(*v4.ip()))
}

fn valid_v6_candidate(bytes: &[u8]) -> bool {
    if bytes.len() != 18 { return false; }
    let addr = AddrMangle::decode(bytes);
    addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast()
}

// The peer sends this uuid to whatever relay_server names, so keep control bytes out of it.
fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> =
    Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}
const SESSION_DIRECT_PROOF_SERIAL: i32 = -604180;
const IPV4_RENDEZVOUS_SERIAL: i32 = -604181;

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 { return; }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        if lock.len() >= max { lock.pop_front(); }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    shared_egress: Option<crate::mapping_observer::SharedEgress>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    relay_policy: crate::relay_policy::Policy,
    punch_metrics: Arc<crate::punch_metrics::Metrics>,
}

#[derive(Clone)]
struct RendezvousOnlineChecker {
    pm: PeerMap,
    device_streams: crate::device_stream::Registry,
}

#[async_trait::async_trait]
impl crate::api_server::OnlineChecker for RendezvousOnlineChecker {
    async fn is_online(&self, peer_id: &str) -> bool {
        if self.device_streams.online_ids().contains(peer_id) {
            return true;
        }
        self.pm.is_online(peer_id, REG_TIMEOUT).await
    }

    async fn online_peer_ids(&self) -> std::collections::HashSet<String> {
        let mut ids = self.pm.online_peer_ids(REG_TIMEOUT).await;
        ids.extend(self.device_streams.online_ids());
        ids
    }
}

#[derive(Clone)]
pub struct RendezvousServer {
    device_streams: crate::device_stream::Registry,
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, (Sink, bool, session_relays::Offer)>>>,
    webrtc_routes: Arc<Mutex<Routes>>,
    pm: PeerMap,
    accounts: crate::account_db::AccountDb,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        let accounts = crate::account_db::AccountDb::new(pm.db.clone()).await?;
        let sync_hub = crate::sync_hub::SyncHub::new();
        let device_streams = crate::device_stream::Registry::default();
        let api_port_arg = get_arg("api-port");
        let api_port: u16 = if !api_port_arg.trim().is_empty() {
            api_port_arg.trim().parse().unwrap_or(crate::api_server::DEFAULT_API_PORT)
        } else {
            u16::try_from(port - 2).unwrap_or(crate::api_server::DEFAULT_API_PORT)
        };
        if api_port > 0 {
            let api_state = Arc::new(crate::api_server::ApiState {
                accounts: accounts.clone(),
                sync_hub,
                online_checker: Arc::new(RendezvousOnlineChecker {
                    pm: pm.clone(),
                    device_streams: device_streams.clone(),
                }),
                server_key: key.clone(),
                rendezvous_port: port,
                api_port,
            });
            tokio::spawn(async move {
                if let Err(err) =
                    crate::api_server::start_api_server(bind_addr, api_port, api_state).await
                {
                    log::error!("HTTP API server error on port {}: {}", api_port, err);
                }
            });
        }
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            webrtc_routes: Arc::new(Mutex::new(Routes::default())),
            pm,
            accounts,
            device_streams,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                shared_egress: crate::mapping_observer::SharedEgress::configured(),
                local_ip,
                relay_policy: crate::relay_policy::Policy::parse(&std::env::var("RELAY_ISP_ROUTES").unwrap_or_default())?,
                punch_metrics: Arc::new(crate::punch_metrics::Metrics::new(
                    std::env::var("P2P_FEEDBACK").is_ok_and(|value| value == "Y")
                )),
            }),
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        if direct_only_enabled() {
            log::info!("DIRECT_ONLY=Y: explicit direct pairing required");
        }
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!("Listening on tcp/udp {}", listener.local_addr()?);
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(mut msg, addr) => {
                            crate::regional_relay::fit_udp_offer(&mut msg);
                            session_relays::fit_udp_offer(&mut msg);
                            allow_err!(socket.send(msg.as_ref(), addr).await);
                        }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if crate::mapping_observer::is_stun(bytes) {
            let reply = crate::mapping_observer::binding_reply(bytes, addr);
            self.inner.punch_metrics.observer(addr, reply.is_some());
            if let (FramedSocket::Direct(listener), Some(reply)) =
                (socket, reply)
            {
                // A transient ICMP error on a measurement must not restart hbbs's UDP socket.
                let sent = listener.get_ref().send_to(&reply, addr).await.is_ok();
                self.inner.punch_metrics.observer_reply(sent);
            }
            return Ok(());
        }
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let serial = rp.serial;
                        self.update_addr(rp, addr, socket).await?;
                        if self.inner.serial > serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if rk.uuid.is_empty() || rk.pk.is_empty() {
                        return Ok(());
                    }
                    let id = rk.id;
                    let ip = addr.ip().to_string();
                    if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
                        return send_rk_res(socket, addr, UUID_MISMATCH).await;
                    } else if !self.check_ip_blocker(&ip, &id).await {
                        return send_rk_res(socket, addr, TOO_FREQUENT).await;
                    }
                    let peer = self.pm.get_or(&id).await;
                    let (changed, ip_changed) = {
                        let peer = peer.read().await;
                        if peer.uuid.is_empty() {
                            (true, false)
                        } else {
                            if peer.uuid == rk.uuid {
                                if peer.info.ip != ip && peer.pk != rk.pk {
                                    log::warn!(
                                        "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                                        id,
                                        ip,
                                        rk.pk,
                                        peer.info.ip,
                                        peer.pk,
                                    );
                                    drop(peer);
                                    return send_rk_res(socket, addr, UUID_MISMATCH).await;
                                }
                            } else {
                                log::warn!(
                                    "Peer {} uuid mismatch: {:?} vs {:?}",
                                    id,
                                    rk.uuid,
                                    peer.uuid
                                );
                                drop(peer);
                                return send_rk_res(socket, addr, UUID_MISMATCH).await;
                            }
                            let ip_changed = peer.info.ip != ip;
                            (
                                peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                                ip_changed,
                            )
                        }
                    };
                    let mut req_pk = peer.read().await.reg_pk;
                    if req_pk.1.elapsed().as_secs() > 6 {
                        req_pk.0 = 0;
                    } else if req_pk.0 > 2 {
                        return send_rk_res(socket, addr, TOO_FREQUENT).await;
                    }
                    req_pk.0 += 1;
                    req_pk.1 = Instant::now();
                    peer.write().await.reg_pk = req_pk;
                    if ip_changed {
                        let mut lock = IP_CHANGES.lock().await;
                        if let Some((tm, ips)) = lock.get_mut(&id) {
                            if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                                *tm = Instant::now();
                                ips.clear();
                                ips.insert(ip.clone(), 1);
                            } else if let Some(v) = ips.get_mut(&ip) {
                                *v += 1;
                            } else {
                                ips.insert(ip.clone(), 1);
                            }
                        } else {
                            lock.insert(
                                id.clone(),
                                (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                            );
                        }
                    }
                    if changed {
                        self.pm.update_pk(id.clone(), peer, addr, rk.uuid, rk.pk.clone(), ip).await;
                        self.device_streams.revoke_changed_key(&id, &rk.pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: register_pk_response::Result::OK.into(),
                        ..Default::default()
                    });
                    socket.send(&msg_out, addr).await?
                }
                Some(rendezvous_message::Union::PunchHoleRequest(_)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // Only forward a one-time reply to its authenticated TCP route.
                    self.forward_udp_punch_answer(&phs, addr).await?;
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegionalRelayDirectory(query)) if ws => {
                    if query.nonce != 0 && query.relay_servers.is_empty() && query.signature.is_empty()
                        && matches!(sink, Some(Sink::Ws(_))) {
                        if let Some(sk) = self.inner.sk.as_ref() {
                            if let Ok(directory) = crate::regional_relay::sign_directory(self.regional_directory(), query.nonce, sk) {
                                let mut reply = RendezvousMessage::new();
                                reply.set_regional_relay_directory(directory);
                                Self::send_to_sink(sink, reply).await;
                            }
                        }
                    }
                    return false;
                }
                Some(rendezvous_message::Union::PunchHoleRequest(mut ph)) => {
                    session_relays::bounded(&mut ph.session_relays);
                    if ph.udp_port != 0 || !ph.webrtc_sdp_offer.is_empty() {
                        ph.websocket_path_ticket.clear();
                    }
                    ph.webrtc_sdp_offer.clear();
                    ph.udp_port = 0;
                    // there maybe several attempt, so sink can be none
                    {
                        let mut pending = self.tcp_punch.lock().await;
                        let source = try_into_v4(addr);
                        if let Some(sink) = sink.take() {
                            pending.insert(source, (sink, ph.direct_only, ph.session_relays.clone()));
                        } else if let Some((_, direct_only, offered)) = pending.get_mut(&source) {
                            if offered != &ph.session_relays { return false; }
                            if *direct_only && !ph.direct_only {
                                drop(pending);
                                allow_err!(self.send_to_tcp_sync(punch_failure(DIRECT_REQUIRED), addr).await);
                                return false;
                            }
                            *direct_only = ph.direct_only;
                        }
                    }
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(mut rf)) => {
                    session_relays::bounded(&mut rf.session_relays);
                    if direct_only_enabled() || (sink.is_none() && self.tcp_punch.lock().await
                        .get(&try_into_v4(addr)).is_some_and(|(_, direct, offered)| *direct || offered != &rf.session_relays))
                    {
                        if sink.is_some() {
                            Self::send_to_sink(sink, relay_refusal(DIRECT_REQUIRED)).await;
                        } else {
                            allow_err!(self.send_to_tcp_sync(relay_refusal(DIRECT_REQUIRED), addr).await);
                        }
                        return false;
                    }
                    match self.accounts.check_rendezvous_access(&rf.token, &rf.id).await {
                        Ok(None) => {}
                        Ok(Some(reason)) => {
                            log::warn!("Relay access denied from {} for peer {}: {}", addr, rf.id, reason);
                            if sink.is_some() {
                                Self::send_to_sink(sink, relay_refusal(reason)).await;
                            } else {
                                allow_err!(self.send_to_tcp_sync(relay_refusal(reason), addr).await);
                            }
                            return false;
                        }
                        Err(err) => {
                            log::error!("Relay access check failed from {} for peer {}: {}", addr, rf.id, err);
                            if sink.is_some() {
                                Self::send_to_sink(sink, relay_refusal("Server access check failed")).await;
                            } else {
                                allow_err!(self.send_to_tcp_sync(relay_refusal("Server access check failed"), addr).await);
                            }
                            return false;
                        }
                    }
                    rf.token.clear();
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {addr}: {err} (length {})",
                            rf.uuid.len()
                        );
                        return false;
                    }
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), (sink, false, rf.session_relays.clone()));
                    }
                    if rf.session_relays.as_ref().is_some_and(|offer| offer.servers.is_empty()
                        || (!rf.relay_server.is_empty() && !offer.servers.contains(&rf.relay_server))) {
                        allow_err!(self.send_to_tcp_sync(relay_refusal(session_relays::UNAVAILABLE), addr).await);
                        return false;
                    }
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        let peer = peer.read().await;
                        let stream = self.device_streams.get(&rf.id, &peer.pk);
                        let peer_addr = peer.socket_addr;
                        let supports = stream.as_ref().map_or(peer.supports_session_relays, |s| s.supports_session_relays);
                        drop(peer);
                        if rf.session_relays.is_some() && !supports {
                            allow_err!(self.send_to_tcp_sync(relay_refusal(session_relays::UNAVAILABLE), addr).await);
                            return false;
                        }
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        msg_out.set_request_relay(rf);
                        if let Some(stream) = stream.and_then(|link| link.tx) {
                            let _ = stream.try_send(msg_out);
                        } else {
                            self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                        }
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {addr}: {err} (length {})",
                            rr.uuid.len()
                        );
                        return false;
                    }
                    rr.webrtc_sdp_answer.clear();
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    self.adjust_relay_server(&mut rr, addr, addr_b);
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(_)) => {
                    let res = register_pk_response::Result::NOT_SUPPORT;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: res.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
    }

    #[inline]
    async fn update_addr(
        &mut self,
        registration: RegisterPeer,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        let id = registration.id;
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
                old.lan_probe = registration.lan_probe;
                old.udp_punch_reply = registration.udp_punch_reply;
                old.udp_endpoint_candidates = registration.udp_endpoint_candidates;
                old.supports_session_relays = registration.supports_session_relays;
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            websocket_path: socket.is_none() && phs.websocket_path,
            session_relays: phs.session_relays,
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a, phs.socket_addr_v6).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // The new LAN probe returns a port over TCP. LAN IPs come from local discovery.
        if la.lan_probe {
            let endpoint = AddrMangle::decode(&la.local_addr);
            if socket.is_some() || !endpoint.ip().is_unspecified() || endpoint.port() == 0 {
                return Ok(());
            }
        }
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            lan_probe: la.lan_probe,
            session_relays: la.session_relays,
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a, la.socket_addr_v6).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
        verified_udp: bool,
    ) -> ResultType<(RendezvousMessage, Option<crate::device_stream::Downlink>)> {
        let mut ph = ph;
        session_relays::bounded(&mut ph.session_relays);
        if direct_only_enabled() && !ph.direct_only {
            return Ok((punch_failure(DIRECT_REQUIRED), None));
        }
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed from {} for peer {} - invalid key", addr, ph.id);
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        match self.accounts.check_rendezvous_access(&ph.token, &ph.id).await {
            Ok(None) => {}
            Ok(Some(reason)) => {
                log::warn!("PunchHole access denied from {} for peer {}: {}", addr, ph.id, reason);
                return Ok((punch_failure(reason), None));
            }
            Err(err) => {
                log::error!("PunchHole access check failed from {} for peer {}: {}", addr, ph.id, err);
                return Ok((punch_failure("Server access check failed"), None));
            }
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, downlink, peer_lan_probe, udp_punch_reply, udp_endpoint_candidates) = {
                let r = peer.read().await;
                let registered = self.device_streams.get(&id, &r.pk);
                let via_stream = registered.is_some();
                (
                    if via_stream { 0 } else { r.last_reg_time.elapsed().as_millis() as i64 },
                    registered.unwrap_or(crate::device_stream::Downlink { addr: r.socket_addr, tx: None, supports_session_relays: r.supports_session_relays }),
                    r.lan_probe && !via_stream,
                    r.udp_punch_reply && !via_stream,
                    r.udp_endpoint_candidates && !via_stream,
                )
            };
            let peer_addr = downlink.addr;
            if let Some(offer) = ph.session_relays.as_mut() {
                if !downlink.supports_session_relays {
                    offer.servers.clear();
                    ph.direct_only = true;
                }
            }
            if elapsed >= REG_TIMEOUT {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            
            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let socket_addr_v6 = if (ph.direct_only && valid_v6_candidate(&ph.socket_addr_v6))
                || self.explicit_v6(&ph.session_relays, &ph.socket_addr_v6) {
                ph.socket_addr_v6
            } else {
                Bytes::new()
            };
            let is_lan = self.is_lan(addr);
            let relay_samples = if ph.direct_only || peer_is_lan || is_lan {
                Vec::new()
            } else if let Some(list) = ph.session_relays.as_ref() {
                session_relays::samples(list, &ph.relay_samples)
            } else {
                crate::regional_relay::ranked(&self.relay_servers0, &self.relay_servers, &ph.relay_samples)
            };
            let mut relay_server = if ph.direct_only || ph.session_relays.is_some() { String::new() } else {
                relay_samples.first().map(|s| s.relay_server.clone())
                    .unwrap_or_else(|| self.get_relay_server(addr.ip(), peer_addr.ip()))
            };
            let force_relay = ph.force_relay
                || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                || (peer_is_lan ^ is_lan);
            if force_relay {
                if ph.direct_only || ph.session_relays.as_ref().is_some_and(|s| s.servers.is_empty()) {
                    return Ok((punch_failure("Direct connection unavailable under relay policy"), None));
                }
                if peer_is_lan && ph.session_relays.is_none() {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            if ph.lan_probe {
                if ws || !peer_lan_probe || force_relay {
                    msg_out.set_punch_hole_response(PunchHoleResponse {
                        other_failure: "LAN probe unavailable".to_owned(),
                        ..Default::default()
                    });
                    return Ok((msg_out, None));
                }
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr: AddrMangle::encode(addr).into(),
                    relay_server,
                    lan_probe: true,
                    relay_samples,
                    session_relays: ph.session_relays,
                    direct_only: ph.direct_only,
                    socket_addr_v6,
                    ..Default::default()
                });
                return Ok((msg_out, Some(downlink)));
            }
            let same_intranet: bool = !(verified_udp && udp_punch_reply)
                && !ws && !force_relay && ph.webrtc_sdp_offer.is_empty()
                && (peer_is_lan && is_lan || try_into_v4(peer_addr).ip() == try_into_v4(addr).ip());
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    relay_samples,
                    session_relays: ph.session_relays,
                    direct_only: ph.direct_only,
                    socket_addr_v6,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    prefer_relay_start: ph.prefer_relay_start && self.allows_session_direct()
                        && !ph.direct_only && (!force_relay || (ws && ph.allow_relay_ice)) && !peer_is_lan && !is_lan
                        && ph.session_relays.as_ref().map_or(!relay_server.is_empty() || self.relay_servers0.is_empty(), |offer| !offer.servers.is_empty())
                        && try_into_v4(addr).ip() != try_into_v4(peer_addr).ip(),
                    allow_relay_ice: ws && ph.allow_relay_ice && !ph.direct_only && self.allows_session_direct()
                        && !direct_only_enabled(),
                    websocket_path_ticket: if ph.direct_only && ph.udp_port == 0 && ph.webrtc_sdp_offer.is_empty()
                        && ph.websocket_path_ticket.len() == 32 {
                        ph.websocket_path_ticket
                    } else { Bytes::new() },
                    relay_samples,
                    session_relays: ph.session_relays,
                    direct_only: ph.direct_only,
                    socket_addr_v6,
                    nat_type: ph.nat_type,
                    relay_server,
                    force_relay,
                    udp_lan_endpoint: if verified_udp && udp_endpoint_candidates && !force_relay && !ws
                        && same_public_ipv4(if ph.udp_observed_ipv4 == 0 { addr } else {
                            SocketAddr::from((std::net::Ipv4Addr::from(ph.udp_observed_ipv4), 0))
                        }, peer_addr) {
                        hbb_common::lan_udp::endpoint(&ph.udp_lan_endpoint).map(|a| a.to_string()).unwrap_or_default()
                    } else { String::new() },
                    udp_observed_ipv4: if verified_udp && udp_endpoint_candidates { ph.udp_observed_ipv4 } else { 0 },
                    udp_port: if udp_punch_reply && !force_relay && !ws
                        && (try_into_v4(addr).is_ipv4() || (verified_udp && udp_endpoint_candidates && ph.udp_observed_ipv4 != 0))
                        && try_into_v4(peer_addr).is_ipv4() && (1..=65535).contains(&ph.udp_port) {
                        ph.udp_port
                    } else { 0 },
                    webrtc_sdp_offer: if force_relay { String::new() } else { ph.webrtc_sdp_offer },
                    ..Default::default()
                });
            }
            Ok((msg_out, Some(downlink)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let peer = peer.read().await;
                let elapsed = peer.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT || self.device_streams.get(peer_id, &peer.pk).is_some() {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    async fn handle_webrtc(
        &mut self,
        bytes: &[u8],
        addr: SocketAddr,
        key: &str,
        sender: &Outbound,
        active_route: &mut Option<Bytes>,
    ) -> ResultType<bool> {
        use rendezvous_message::Union;

        match RendezvousMessage::parse_from_bytes(bytes)?.union {
            Some(Union::RegionalRelayDirectory(query)) if query.relay_servers.is_empty()
                && query.signature.is_empty() && query.nonce == 0 => {
                let mut reply = RendezvousMessage::new();
                reply.set_regional_relay_directory(self.regional_directory());
                sender.try_send(reply)?;
            }
            Some(Union::P2pFeedback(report)) => {
                self.inner.punch_metrics.report(report);
                return Ok(false);
            }
            // This handler is reached only after the rendezvous key exchange. Keep the
            // connection available for RelayResponse after proving possession of its
            // directional key. Ordinary NAT requests retain their one-shot behavior.
            Some(Union::TestNatRequest(request)) if request.serial == IPV4_RENDEZVOUS_SERIAL => {
                // Advertise only this hbbs listener, on its authenticated channel.
                // STUN observers and relay servers can belong to other operators.
                let mut response = TestNatResponse::new();
                if self.allows_session_direct() {
                    if let Some(endpoint) = std::env::var("RUSTDESK_RENDEZVOUS_IPV4").ok()
                        .and_then(|s| s.parse::<std::net::SocketAddrV4>().ok())
                        .filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast() && !a.ip().is_broadcast())
                    {
                        response.cu = MessageField::some(ConfigUpdate {
                            serial: IPV4_RENDEZVOUS_SERIAL,
                            rendezvous_servers: vec![endpoint.to_string()],
                            ..Default::default()
                        });
                    }
                }
                let mut reply = RendezvousMessage::new();
                reply.set_test_nat_response(response);
                sender.try_send(reply)?;
            }
            Some(Union::TestNatRequest(request)) if request.serial == SESSION_DIRECT_PROOF_SERIAL => {
                let mut reply = RendezvousMessage::new();
                reply.set_test_nat_response(TestNatResponse {
                    port: if self.allows_session_direct() { i32::from(addr.port()) } else { 0 },
                    ..Default::default()
                });
                sender.try_send(reply)?;
            }
            Some(Union::PunchHoleRequest(mut ph)) if !ph.webrtc_sdp_offer.is_empty()
                || (!ph.force_relay && (1..=65535).contains(&ph.udp_port)) =>
            {
                let direct_only = ph.direct_only;
                let session_key = if ph.webrtc_sdp_offer.is_empty() {
                    String::new()
                } else if let Some(key) = webrtc_signaling::description_key(&ph.webrtc_sdp_offer, "offer", direct_only) {
                    key
                } else if direct_only {
                    sender.try_send(punch_failure(DIRECT_UNAVAILABLE))?;
                    return Ok(true);
                } else {
                    return Ok(false);
                };
                let peer_id = ph.id.clone();
                let candidate_ports = if session_key.is_empty() && self.allows_session_direct() {
                    crate::mapping_observer::offer_ports(&mut ph, addr)
                } else { Vec::new() };
                let (mut msg, peer) = self.handle_punch_hole_request(addr, ph, key, false, !candidate_ports.is_empty()).await?;
                let Some(downlink) = peer else {
                    let _ = sender.try_send(msg);
                    return Ok(true);
                };
                let peer = downlink.addr;
                let direct_only = msg.punch_hole().direct_only;
                if !msg.has_punch_hole()
                    || (msg.punch_hole().webrtc_sdp_offer.is_empty() && msg.punch_hole().udp_port == 0)
                {
                    return Ok(false);
                }
                if session_key.is_empty() && self.allows_session_direct() {
                    msg.mut_punch_hole().udp_candidate_ports = candidate_ports;
                    if let Some(SocketAddr::V4(wan)) = self.inner.shared_egress.and_then(|nat| nat.candidate(addr, peer)) {
                        msg.mut_punch_hole().shared_egress_ipv4 = Bytes::copy_from_slice(&wan.ip().octets());
                    }
                }
                let mut routes = self.webrtc_routes.lock().await;
                if let Some(token) = active_route {
                    let Some(route) = routes.get(token) else {
                        return Ok(true);
                    };
                    if route.peer_id != peer_id || route.peer != peer || route.session_key != session_key
                        || route.direct_only != direct_only || route.session_relays != msg.punch_hole().session_relays
                        || !route.retry_offer()
                    {
                        return Ok(true);
                    }
                    msg.mut_punch_hole().socket_addr = token.clone();
                    if msg.punch_hole().prefer_relay_start {
                        let offer = msg.mut_punch_hole();
                        offer.prefer_relay_start = route.relay_start_token.is_some();
                        if let Some(reply) = &route.relay_start_token {
                            offer.relay_start_token = Bytes::copy_from_slice(reply);
                        }
                    }
                    if let Some(reply) = route.udp_reply_token.as_ref() {
                        msg.mut_punch_hole().udp_reply_token = Bytes::copy_from_slice(reply);
                    } else {
                        msg.mut_punch_hole().udp_port = 0;
                    }
                    self.deliver_peer(msg, peer, route.downlink.as_ref())?;
                } else {
                    let token = msg.punch_hole().socket_addr.clone();
                    if !routes.start(token.clone(), addr, peer, peer_id, session_key, sender.clone()) {
                        return Ok(false);
                    }
                    if let Some(route) = routes.get(&token) {
                        route.downlink = downlink.tx.clone();
                        route.session_relays = msg.punch_hole().session_relays.clone();
                        route.direct_only = direct_only;
                        if msg.punch_hole().prefer_relay_start {
                            let mut reply = [0; 16];
                            sodiumoxide::randombytes::randombytes_into(&mut reply);
                            route.relay_start_token = Some(reply);
                            msg.mut_punch_hole().relay_start_token = Bytes::copy_from_slice(&reply);
                        }
                        route.lan_udp = !msg.punch_hole().udp_lan_endpoint.is_empty();
                        if msg.punch_hole().udp_port > 0 {
                            let mut reply = [0; 16];
                            sodiumoxide::randombytes::randombytes_into(&mut reply);
                            route.udp_reply_token = Some(reply);
                            msg.mut_punch_hole().udp_reply_token = Bytes::copy_from_slice(&reply);
                        }
                    }
                    *active_route = Some(token);
                    log::debug!("WebRTC offer forwarded to registered peer at {}", peer.ip());
                    self.deliver_peer(msg, peer, downlink.tx.as_ref())?;
                }
            }
            Some(Union::IceCandidate(mut ice)) => {
                let mut routes = self.webrtc_routes.lock().await;
                if let Some(token) = active_route {
                    if let Some(route) = routes.get(token) {
                        if ice.socket_addr.is_empty() && ice.id == route.peer_id
                            && route.allows_candidate(&ice, false)
                        {
                            ice.id.clear();
                            let mut msg = RendezvousMessage::new();
                            msg.set_ice_candidate(ice);
                            self.deliver_peer(msg, route.peer, route.downlink.as_ref())?;
                        }
                    }
                } else if let Some(route) = routes.get(&ice.socket_addr) {
                    if ice.id.is_empty() && try_into_v4(route.peer).ip() == addr.ip()
                        && route.allows_candidate(&ice, true)
                    {
                        ice.socket_addr = Bytes::new();
                        let mut msg = RendezvousMessage::new();
                        msg.set_ice_candidate(ice);
                        let _ = route.sender.try_send(msg);
                    }
                }
            }
            Some(Union::RequestRelay(_)) if active_route.is_some() => {
                let routes = &mut *self.webrtc_routes.lock().await;
                if active_route.as_ref().and_then(|token| routes.get(token))
                    .is_some_and(|route| route.direct_only)
                {
                    sender.try_send(relay_refusal(DIRECT_REQUIRED))?;
                } else {
                    return Ok(false);
                }
            }
            Some(Union::PunchHoleSent(phs)) if !phs.webrtc_sdp_answer.is_empty() => {
                if let Some((_, sender, direct_only, offered)) = self.webrtc_answer_route(
                    &phs.socket_addr, addr, &phs.id, &phs.webrtc_sdp_answer,
                ).await {
                    let pk = self.get_pk(&phs.version, phs.id).await;
                    if !pk.is_empty() {
                        let mut msg = RendezvousMessage::new();
                        let mut response = PunchHoleResponse {
                            socket_addr: AddrMangle::encode(addr).into(),
                            pk,
                            relay_server: phs.relay_server,
                            session_relays: phs.session_relays,
                            socket_addr_v6: if direct_only || self.explicit_v6(&offered, &phs.socket_addr_v6) { phs.socket_addr_v6 } else { Bytes::new() },
                            webrtc_sdp_answer: phs.webrtc_sdp_answer,
                            ..Default::default()
                        };
                        if let Ok(nat) = phs.nat_type.enum_value() {
                            response.set_nat_type(nat);
                        }
                        msg.set_punch_hole_response(response);
                        let _ = sender.try_send(apply_direct_policy(session_relays::response(msg, &offered), direct_only));
                        log::debug!("WebRTC answer forwarded");
                    }
                }
            }
            Some(Union::RelayResponse(mut rr)) => {
                let route = if rr.webrtc_sdp_answer.is_empty() {
                    let mut routes = self.webrtc_routes.lock().await;
                    let Some(route) = routes.get(&rr.socket_addr) else { return Ok(false) };
                    if !route.accepts_answer(addr, rr.id()) {
                        return Ok(true);
                    }
                    let accept = if rr.prefer_relay_start {
                        if !route.direct_only && !rr.relay_server.is_empty() && validate_relay_uuid(&rr.uuid).is_ok()
                            && route.relay_start_token.as_ref().is_some_and(|token|
                                sodiumoxide::utils::memcmp(token, &rr.relay_start_token)) {
                            route.relay_start_token = None;
                            rr.relay_start_token.clear();
                            true
                        } else { false }
                    } else {
                        route.session_key.is_empty() || (route.direct_only && valid_v6_candidate(&rr.socket_addr_v6))
                            || self.explicit_v6(&route.session_relays, &rr.socket_addr_v6)
                            || (route.session_relays.is_some() && rr.session_relays.is_some()
                                && !rr.refuse_reason.is_empty() && rr.uuid.is_empty() && rr.relay_server.is_empty())
                    };
                    accept.then(|| (route.controller, route.sender.clone(), route.direct_only, route.session_relays.clone()))
                } else {
                    self.webrtc_answer_route(
                        &rr.socket_addr, addr, rr.id(), &rr.webrtc_sdp_answer,
                    ).await
                };
                if let Some((controller, sender, direct_only, offered)) = route {
                    let pk = self.get_pk(&rr.version, rr.id().to_owned()).await;
                    if !pk.is_empty() {
                        rr.set_pk(pk);
                        rr.socket_addr = Bytes::new();
                        self.adjust_relay_server(&mut rr, addr, controller);
                        let mut msg = RendezvousMessage::new();
                        msg.set_relay_response(rr);
                        let _ = sender.try_send(apply_direct_policy(session_relays::response(msg, &offered), direct_only));
                        log::debug!("WebRTC answer and relay fallback forwarded");
                    }
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    async fn forward_udp_punch_answer(&mut self, answer: &PunchHoleSent, from: SocketAddr) -> ResultType<bool> {
        let from = try_into_v4(from);
        let (sender, sdp, direct_only, endpoint, lan_udp, offered) = {
            let mut routes = self.webrtc_routes.lock().await;
            let Some(route) = routes.get(&answer.socket_addr) else {
                return Ok(!answer.udp_reply_token.is_empty());
            };
            if !route.accepts_answer(from, &answer.id)
                || !route.udp_reply_token.as_ref()
                    .is_some_and(|token| token.as_slice() == answer.udp_reply_token.as_ref())
            {
                return Ok(true);
            }
            route.udp_reply_token = None;
            let sdp = if !route.session_key.is_empty()
                && webrtc_signaling::description_key(&answer.webrtc_sdp_answer, "answer", route.direct_only).is_some()
            {
                answer.webrtc_sdp_answer.clone()
            } else {
                String::new()
            };
            let mut endpoint = from;
            if route.session_key.is_empty() && self.allows_session_direct() {
                if let Some(wan) = self.inner.shared_egress.and_then(|nat| nat.candidate(from, route.controller)) {
                    endpoint = wan;
                }
            }
            (route.sender.clone(), sdp, route.direct_only, endpoint, route.lan_udp, route.session_relays.clone())
        };
        let candidate_ports = crate::mapping_observer::verified_ports(&answer.udp_mapping_tickets, from);
        let has_candidates = !candidate_ports.is_empty();
        let mut response = PunchHoleResponse {
            socket_addr: AddrMangle::encode(endpoint).into(),
            pk: self.get_pk(&answer.version, answer.id.clone()).await,
            relay_server: answer.relay_server.clone(),
            session_relays: answer.session_relays.clone(),
            socket_addr_v6: if direct_only || self.explicit_v6(&offered, &answer.socket_addr_v6) { answer.socket_addr_v6.clone() } else { Bytes::new() },
            webrtc_sdp_answer: sdp,
            is_udp: true,
            udp_lan_endpoint: if lan_udp && has_candidates {
                hbb_common::lan_udp::endpoint(&answer.udp_lan_endpoint).map(|a| a.to_string()).unwrap_or_default()
            } else { String::new() },
            udp_candidate_ports: candidate_ports,
            udp_probe_key: if has_candidates && answer.webrtc_sdp_answer.is_empty()
                && self.allows_session_direct() {
                Bytes::copy_from_slice(&sodiumoxide::crypto::hash::sha256::hash(&answer.udp_reply_token).0)
            } else { Bytes::new() },
            ..Default::default()
        };
        if let Ok(nat) = answer.nat_type.enum_value() {
            response.set_nat_type(nat);
        }
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_response(response);
        let _ = sender.try_send(apply_direct_policy(session_relays::response(msg, &offered), direct_only));
        Ok(true)
    }

    async fn webrtc_answer_route(
        &self,
        token: &Bytes,
        from: SocketAddr,
        peer_id: &str,
        answer: &str,
    ) -> Option<(SocketAddr, Outbound, bool, session_relays::Offer)> {
        let target = {
            let mut routes = self.webrtc_routes.lock().await;
            let route = routes.get(token)?;
            route.accepts_answer(from, peer_id)
                .then(|| (route.controller, route.sender.clone(), route.direct_only, route.session_relays.clone()))?
        };
        webrtc_signaling::description_key(answer, "answer", target.2)?;
        Some(target)
    }

    fn explicit_v6(&self, offer: &session_relays::Offer, bytes: &[u8]) -> bool {
        offer.is_some() && self.allows_session_direct() && valid_v6_candidate(bytes)
            && matches!(AddrMangle::decode(bytes).ip(), std::net::IpAddr::V6(ip) if ip.segments()[0] & 0xe000 == 0x2000)
    }

    fn adjust_relay_server(&self, rr: &mut RelayResponse, from: SocketAddr, to: SocketAddr) {
        if rr.session_relays.is_none() && !rr.relay_server.is_empty() {
            if self.is_lan(to) {
                rr.relay_server = self.inner.local_ip.clone();
            } else if rr.relay_server == self.inner.local_ip {
                rr.relay_server = self.get_relay_server(from.ip(), to.ip());
            }
        }
    }

    #[inline]
    async fn send_to_tcp(&mut self, mut msg: RendezvousMessage, addr: SocketAddr, ipv6: Bytes) {
        if let Some((sink, direct_only, offered)) = self.tcp_punch.lock().await.remove(&try_into_v4(addr)) {
            if (direct_only && valid_v6_candidate(&ipv6)) || self.explicit_v6(&offered, &ipv6) {
                msg.mut_punch_hole_response().socket_addr_v6 = ipv6;
            }
            tokio::spawn(async move {
                Self::send_to_sink(&mut Some(sink), apply_direct_policy(session_relays::response(msg, &offered), direct_only)).await;
            });
        }
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(Sink::Queued(sender)) = sink {
            let _ = sender.try_send(msg);
            return;
        }
        if let Some(sink) = sink.as_mut() {
            if let Ok(bytes) = msg.write_to_bytes() {
                match sink {
                    Sink::TcpStream(s) => {
                        allow_err!(s.send(Bytes::from(bytes)).await);
                    }
                    Sink::Ws(ws) => {
                        allow_err!(ws.send(tungstenite::Message::Binary(Bytes::from(bytes))).await);
                    }
                    Sink::Queued(_) => unreachable!(),
                }
            }
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let route = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        if let Some((sink, direct_only, offered)) = route {
            Self::send_to_sink(&mut Some(sink), apply_direct_policy(session_relays::response(msg, &offered), direct_only)).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws, false).await?;
        if let Some(peer) = to_addr {
            self.deliver_peer(msg, peer.addr, peer.tx.as_ref())?;
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    fn deliver_peer(&self, msg: RendezvousMessage, addr: SocketAddr, stream: Option<&Outbound>) -> ResultType<()> {
        if let Some(stream) = stream { stream.try_send(msg)?; }
        else { self.tx.send(Data::Msg(msg.into(), addr))?; }
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn regional_directory(&self) -> RegionalRelayDirectory {
        let mut directory = if !direct_only_enabled() && crate::regional_relay::enabled(&self.relay_servers0) {
            crate::regional_relay::directory(&self.relay_servers0, &self.relay_servers)
        } else {
            RegionalRelayDirectory::new()
        };
        directory.allow_session_direct = self.allows_session_direct();
        directory
    }

    fn get_relay_server(&self, pa: IpAddr, pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        if let Some(relay) = self.inner.relay_policy.select(pa, pb, &self.relay_servers) {
            return relay.to_owned();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>"
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("p2p-metrics") => {
                res = self.inner.punch_metrics.snapshot();
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        if !ws {
            if let Some(sk) = self.inner.sk.clone() {
                // Legacy clients send the first frame. WebRTC clients wait for our signed key.
                if timeout(175, stream.peek(&mut [0u8; 1])).await.is_err() {
                    return self.handle_secure_listener(stream, addr, key, &sk).await;
                }
            }
        }
        let mut sink;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                // X-Real-IP / X-Forwarded-For are trusted as-is so that the real
                // client IP is preserved when the WebSocket port runs behind a
                // reverse proxy (WSS). They are NOT validated: anyone who can reach
                // this port directly can spoof an arbitrary IP, bypassing IP-based
                // rate limiting / blocking and corrupting logged IPs. Do not expose
                // the WebSocket port directly to untrusted networks; only the
                // reverse proxy, which overwrites these headers, should be able to
                // connect to it.
                // https://github.com/rustdesk/rustdesk-server/issues/634
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    if let Ok(ip) = ip.parse() {
                        addr = SocketAddr::new(ip, addr.port());
                    }
                }
                Ok(response)
            };
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Ws(a));
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    if let Some(request) = crate::device_stream::hello(&bytes) {
                        if let (Some(sk), Some(Sink::Ws(tx))) = (self.inner.sk.as_ref(), sink.take()) {
                            let ws = tx.reunite(b).map_err(|_| hbb_common::anyhow::anyhow!("Device stream unavailable"))?;
                            return crate::device_stream::serve(crate::device_stream::Wire::Ws(ws), request,
                                try_into_v4(addr), &self.pm, &self.device_streams, sk).await;
                        }
                        return Ok(());
                    }
                    if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                        break;
                    }
                }
            }
        } else {
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, mut b) = framed.split();
            sink = Some(Sink::TcpStream(a));
            while let Ok(Some(Ok(bytes))) = timeout(30_000, b.next()).await {
                if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                    break;
                }
            }
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    async fn handle_secure_listener(
        &mut self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        sk: &sign::SecretKey,
    ) -> ResultType<()> {
        static SLOTS: Semaphore = Semaphore::const_new(256);
        let _slot = SLOTS.try_acquire()?;
        let addr = try_into_v4(addr);
        let mut conn = FramedStream::from(stream, addr);
        conn.set_send_timeout(2000);
        conn.set_max_packet_length(webrtc_signaling::FRAME_LIMIT);
        let mut first = webrtc_signaling::begin_key_exchange(
            &mut conn,
            sk,
            self.allows_session_direct(),
            self.inner.punch_metrics.enabled(),
            !direct_only_enabled() && crate::regional_relay::enabled(&self.relay_servers0),
        )
        .await?;
        if conn.is_secured() {
            let Some(bytes) = timeout(30_000, conn.next()).await?.transpose()? else { return Ok(()) };
            if let Some(request) = crate::device_stream::hello(&bytes) {
                drop(_slot);
                return crate::device_stream::serve(crate::device_stream::Wire::Tcp(conn), request,
                    addr, &self.pm, &self.device_streams, sk).await;
            }
            first = Some(bytes);
        }
        let (sender, mut outgoing) = mpsc::channel(96);
        let mut active_route = None;
        let mut sink = Some(Sink::Queued(sender.clone()));
        let result = async {
            loop {
                let bytes = if let Some(bytes) = first.take() {
                    bytes
                } else {
                    tokio::select! {
                        biased;
                        Some(msg) = outgoing.recv() => {
                            conn.send(&msg).await?;
                            continue;
                        }
                        frame = timeout(30_000, conn.next()) => {
                            let Some(bytes) = frame?.transpose()? else { break };
                            bytes
                        }
                    }
                };
                if conn.is_secured() && self.handle_webrtc(&bytes, addr, key, &sender, &mut active_route).await? {
                    continue;
                }
                if !self.handle_tcp(&bytes, &mut sink, addr, key, false).await {
                    while let Ok(msg) = outgoing.try_recv() {
                        conn.send(&msg).await?;
                    }
                    break;
                }
            }
            Ok(())
        }.await;
        if let Some(token) = active_route {
            self.webrtc_routes.lock().await.remove(&token);
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&addr);
        }
        result
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn allows_session_direct(&self) -> bool {
        // A server-wide grant cannot express which pairs may connect under a LAN mask.
        self.inner.mask.is_none() && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
    }

    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }
}
