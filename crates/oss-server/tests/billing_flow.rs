//! The `billing_ssc` client: against a scripted biller (exact packets, from
//! PRIVATE's ASSS-compiled vectors where they apply) and end to end against
//! `oss-biller` over UDP with two zones.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oss_proto::Packet;
use oss_proto::billing::{BillerLogin, BillerToServer, PlayerScore, ServerToBiller, login_result};
use oss_proto::c2s::{self, GoArena, Login};
use oss_proto::common::chat_type;
use oss_proto::s2c::{self, ChatBody, LoginResponse, S2CChat};
use oss_proto::wire::FixedStr;

use oss_server::config::MemSource;
use oss_server::modules::billing_ssc::{BillerConnector, BillerLink, LinkEvent, LinkState};
use oss_server::modules::core as core_mod;
use oss_server::modules::stats::{Stats, stat};
use oss_server::net::Loopback;
use oss_server::player::{ClientKind, PlayerId};
use oss_server::registry::{Owner, Scope};
use oss_server::runtime::ServerBuilder;
use oss_server::time::Ticks;
use oss_server::zone::Zone;

const VECTORS: &str = include_str!("fixtures/asss-vectors/billing-ssc.txt");

fn vector(name: &str) -> Vec<u8> {
    let line = VECTORS
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(name))
        .expect("vector");
    let mut f = line.split_whitespace();
    let len: usize = f.nth(2).and_then(|n| n.parse().ok()).expect("len");
    let hex = f.next().expect("hex");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    assert_eq!(bytes.len(), len);
    bytes
}

#[derive(Default)]
struct Script {
    to_zone: VecDeque<LinkEvent>,
    from_zone: Vec<Vec<u8>>,
    connects: usize,
    closed: bool,
}

struct FakeLink(Arc<Mutex<Script>>);

impl BillerLink for FakeLink {
    fn poll(&mut self, events: &mut Vec<LinkEvent>) {
        if let Ok(mut s) = self.0.lock() {
            events.extend(s.to_zone.drain(..));
        }
    }
    fn send(&mut self, packet: &[u8], _reliable: bool) {
        if let Ok(mut s) = self.0.lock() {
            s.from_zone.push(packet.to_vec());
        }
    }
    fn close(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.closed = true;
        }
    }
}

struct FakeConnector(Arc<Mutex<Script>>);

impl BillerConnector for FakeConnector {
    fn connect(&self, _addr: SocketAddr) -> Option<Box<dyn BillerLink>> {
        if let Ok(mut s) = self.0.lock() {
            s.connects += 1;
            s.closed = false;
        }
        Some(Box::new(FakeLink(self.0.clone())))
    }
}

const GLOBAL: &str = "[Chat]\nMessageReliable = 1\n[Listen]\nPort = 5000\n\
[Billing]\nIP = 127.0.0.1\nPort = 1850\nServerID = 5000\nGroupID = 1\nScoreID = 5000\n\
ServerName = OSS Test Zone\nPassword = billpw\nRetryInterval = 5\n\
LocalChats = zonechat\nLocalChatPrefix = zz\n";

struct H {
    zone: Zone,
    lo: Loopback,
    t: u64,
}

/// Builds a zone with `billing_ssc` from `global`.
fn try_zone(global: &str) -> Result<Zone, oss_server::runtime::ServerError> {
    let src = MemSource::new([
        ("conf/global.conf", global.to_owned()),
        (
            "conf/groupdef.conf",
            "[default]\ncmd_go = 1\ncmd_usage = 1\ncmd_userid = 1\ncmd_userdbadm = 1\ncmd_find = 1\n"
                .to_owned(),
        ),
        (
            "arenas/(default)/arena.conf",
            "[Modules]\nAttachModules = \n".to_owned(),
        ),
    ]);
    let mut modules: Vec<String> = oss_server::modules::DEFAULT_MODULES
        .iter()
        .filter(|s| **s != "auth_file")
        .map(|s| (*s).to_owned())
        .collect();
    modules.push("billing_ssc".into());
    ServerBuilder::with_source(src)
        .modules(modules)
        .build_zone()
}

impl H {
    fn new(global: &str) -> Self {
        let zone = try_zone(global).expect("zone");
        Self {
            zone,
            lo: Loopback::default(),
            t: 0,
        }
    }

    fn tick(&mut self, n: u64) {
        for _ in 0..n {
            self.t += 1;
            self.zone.set_now(Ticks(self.t));
            oss_server::timers::run_due(&mut self.zone);
            self.lo.collect(&mut self.zone);
        }
    }

    fn send(&mut self, p: PlayerId, data: &[u8]) {
        self.zone.handle_packet(p, data);
        self.lo.collect(&mut self.zone);
    }

    fn take(&mut self, p: PlayerId) -> Vec<Vec<u8>> {
        self.lo.take(p).into_iter().map(|(d, _)| d).collect()
    }

    fn start_login(&mut self, name: &str, pw: &str, new_user: bool) -> PlayerId {
        let p = core_mod::new_connection(&mut self.zone, ClientKind::Vie, None).expect("slot");
        let mut buf = Vec::new();
        Login {
            kind: c2s::kind::LOGIN,
            flags: u8::from(new_user),
            name: FixedStr::new(name.as_bytes()),
            password: FixedStr::new(pw.as_bytes()),
            machine_id: 0xDEAD_BEEF,
            connect_type: 4,
            timezone_bias: -60,
            unknown1: 0,
            client_version: 134,
            field444: 444,
            bound_ip: 0,
            permission_id: 99,
            server_ip: 0,
            bound_port: 0,
            redirect_id: 0,
            using_proxy: 0,
            unused: 0,
            cont_id: None,
        }
        .encode(&mut buf);
        self.send(p, &buf);
        p
    }

    fn login_code(&mut self, p: PlayerId) -> Option<u8> {
        self.login_reply(p).map(|r| r.code)
    }

    fn login_reply(&mut self, p: PlayerId) -> Option<LoginResponse> {
        self.take(p)
            .iter()
            .find(|d| d[0] == s2c::kind::LOGIN_RESPONSE)
            .map(|d| LoginResponse::decode(d).expect("login response"))
    }

    /// The player sends a registration form (C2S `0x17`).
    fn send_form(&mut self, p: PlayerId, form: &c2s::Registration) {
        let mut buf = Vec::new();
        form.encode(&mut buf);
        self.send(p, &buf);
    }

    fn enter(&mut self, p: PlayerId) {
        let mut buf = Vec::new();
        GoArena {
            ship: 8,
            allow_audio: 1,
            obscenity_filter: 0,
            x_res: 1024,
            y_res: 768,
            arena_type: -1,
            arena: FixedStr::new(b""),
            optional_graphics: None,
        }
        .encode(&mut buf);
        self.send(p, &buf);
        self.tick(10);
        self.take(p);
    }

    fn chat(&mut self, p: PlayerId, kind: u8, target: i16, text: &str) {
        let mut buf = Vec::new();
        c2s::C2SChat(ChatBody {
            kind,
            sound: 0,
            pid: target,
            text: text.as_bytes().to_vec(),
        })
        .encode(&mut buf);
        self.send(p, &buf);
    }
}

fn chats(pkts: &[Vec<u8>]) -> Vec<(u8, String)> {
    pkts.iter()
        .filter(|d| d[0] == s2c::kind::CHAT)
        .map(|d| S2CChat::decode(d).expect("chat").0)
        .map(|c| (c.kind, String::from_utf8_lossy(&c.text).into_owned()))
        .collect()
}

/// Where a captured log goes.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `?password` and the biller's other commands carry passwords. One typed in
/// a private message is not sent on, and its log line (at `debug`) names the
/// command without what followed it.
#[test]
fn a_biller_command_sent_to_a_player_is_logged_without_its_password() {
    let (mut h, s, alice) = scripted_with("alice");
    let bob = login_as(&mut h, &s, "bob");
    h.enter(alice);
    h.enter(bob);
    sent(&s);
    let buf = LogBuf::default();
    let out = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || out.clone())
        .finish();
    tracing::subscriber::with_default(sub, || {
        let to = i16::try_from(bob.0).expect("pid");
        h.chat(alice, chat_type::PRIVATE, to, "?password=pw-Zq7Kx2");
        h.chat(alice, chat_type::PRIVATE, to, "?password:pw-Zq7Kx2");
    });
    let log = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf-8");
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("unknown command") && l.contains("cmd=\"password\""))
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(
        !log.contains("Zq7Kx2"),
        "the password is in the log:\n{log}"
    );
    assert!(
        !sent(&s)
            .iter()
            .any(|d| d.windows(6).any(|w| w == b"Zq7Kx2")),
        "a command aimed at a player is not the biller's"
    );
}

fn scripted() -> (H, Arc<Mutex<Script>>) {
    let mut h = H::new(GLOBAL);
    let script = Arc::new(Mutex::new(Script::default()));
    h.zone.reg.provide::<dyn BillerConnector>(
        Owner(9999),
        Scope::Global,
        Arc::new(FakeConnector(script.clone())),
    );
    (h, script)
}

fn push(s: &Arc<Mutex<Script>>, ev: LinkEvent) {
    s.lock().expect("lock").to_zone.push_back(ev);
}

fn sent(s: &Arc<Mutex<Script>>) -> Vec<Vec<u8>> {
    std::mem::take(&mut s.lock().expect("lock").from_zone)
}

/// The connection id of the one login the zone has sent the biller since
/// [`sent`] was last called.
fn login_cid(s: &Arc<Mutex<Script>>) -> u32 {
    let logins: Vec<u32> = sent(s)
        .iter()
        .filter_map(|d| match ServerToBiller::decode(d) {
            Ok(ServerToBiller::UserLogin(l)) => Some(l.connection_id),
            _ => None,
        })
        .collect();
    assert_eq!(logins.len(), 1, "exactly one login sent");
    logins[0]
}

#[test]
fn scripted_biller() {
    let (mut h, s) = scripted();
    h.tick(10);
    assert_eq!(s.lock().expect("lock").connects, 1);
    push(&s, LinkEvent::Connected);
    h.tick(1);
    // S2B_ServerConnect, byte for byte as ASSS builds it
    assert_eq!(sent(&s), vec![vector("connect")]);

    // logins wait for the biller while it hasn't answered
    assert_eq!(
        oss_server::modules::billing_ssc::link_state(&h.zone),
        LinkState::WaitLogin
    );
    let early = h.start_login("early", "x", false);
    h.tick(10);
    assert!(h.login_code(early).is_some());
    assert!(
        h.zone
            .players
            .get(early)
            .is_some_and(|p| p.name == "^early")
    );

    // any packet from the biller completes its login
    push(&s, LinkEvent::Packet(vec![0x33, b'i', b'd']));
    h.tick(1);
    assert_eq!(sent(&s), vec![vector("capabilities")]);
    assert_eq!(
        oss_server::modules::billing_ssc::link_state(&h.zone),
        LinkState::LoggedIn
    );

    // player login goes to the biller
    let p = h.start_login("player", "pw", false);
    h.tick(1);
    assert_eq!(h.login_code(p), None);
    let out = sent(&s);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].len(), 86, "VIE login stops before ClientExtraData");
    let ServerToBiller::UserLogin(l) = ServerToBiller::decode(&out[0]).expect("decode") else {
        panic!("not a login");
    };
    assert_eq!(l.name.as_bytes(), b"player");
    assert_eq!(l.password.as_bytes(), b"pw");
    // a connection id of its own, not the player id
    let cid = l.connection_id;
    assert_eq!(
        (l.machine_id, l.timezone, l.timezone_high),
        (0xDEAD_BEEF, -60, 0xFFFF)
    );
    assert_eq!(l.client_version, 134);

    // the biller's answer (ASSS vector, with our connection id)
    let mut ok = vector("login_ok");
    ok[2..6].copy_from_slice(&cid.to_le_bytes());
    push(&s, LinkEvent::Packet(ok));
    h.tick(10);
    assert_eq!(h.login_code(p), Some(0));
    {
        let pl = h.zone.players.get(p).expect("player");
        assert_eq!((pl.name.as_str(), pl.squad.as_str()), ("Player", "Squad"));
        assert!(pl.authenticated);
    }
    assert_eq!(
        oss_server::modules::billing_ssc::user_id(&h.zone, p),
        Some(4242)
    );
    h.enter(p);
    h.chat(p, chat_type::PUBLIC, 0, "?usage");
    let texts: Vec<String> = chats(&h.take(p)).into_iter().map(|c| c.1).collect();
    assert!(
        texts
            .iter()
            .any(|t| t == "first played: 08-04-2003 15:55:51")
    );
    assert!(texts.iter().any(|t| t.starts_with("  total:     1:00:")));

    // channel chat, remote privates and unknown commands go to the biller
    sent(&s);
    h.chat(p, chat_type::CHANNEL, 0, "hello");
    h.chat(p, chat_type::CHANNEL, 0, "2;yo");
    h.chat(p, chat_type::REMOTE_PRIVATE, 0, ":someone:hi there");
    h.chat(p, chat_type::PUBLIC, 0, "?squadlist");
    h.chat(p, chat_type::PUBLIC, 0, "?chat=zonechat,other");
    let got: Vec<ServerToBiller> = sent(&s)
        .iter()
        .map(|d| ServerToBiller::decode(d).expect("decode"))
        .collect();
    let chan = |c: &[u8], t: &[u8]| ServerToBiller::UserChannelChat {
        connection_id: cid,
        channel: FixedStr::new(c),
        text: t.to_vec(),
    };
    let cmd = |t: &[u8]| ServerToBiller::UserCommand {
        connection_id: cid,
        text: t.to_vec(),
    };
    assert_eq!(
        got,
        vec![
            chan(b"1", b"hello"),
            chan(b"2", b"yo"),
            ServerToBiller::UserRemotePrivate {
                connection_id: u32::MAX,
                group_id: 1,
                kind: 2,
                sound: 0,
                text: b":someone:(Player)>hi there".to_vec(),
            },
            cmd(b"?squadlist"),
            cmd(b"?chat=$l$zz|zonechat,other"),
        ]
    );

    // messages from the biller
    h.take(p);
    let b2s = |pkt: BillerToServer| LinkEvent::Packet(pkt.to_bytes());
    push(
        &s,
        b2s(BillerToServer::ZoneMessage {
            source_server: 1,
            kind: 2,
            sound: 0,
            text: b":player:(bob)>hey".to_vec(),
        }),
    );
    push(
        &s,
        b2s(BillerToServer::ChannelMessage {
            connection_id: cid,
            channel: 3,
            text: b"bob> hi".to_vec(),
        }),
    );
    push(
        &s,
        b2s(BillerToServer::ArenaMessage {
            connection_id: cid,
            text: b"$l$zz|zonechat: Player".to_vec(),
        }),
    );
    push(
        &s,
        b2s(BillerToServer::UserPacket {
            connection_id: cid,
            data: vec![s2c::kind::LOGIN_TEXT, b'x', 0],
        }),
    );
    h.tick(1);
    let out = h.take(p);
    assert_eq!(
        chats(&out),
        vec![
            (chat_type::REMOTE_PRIVATE, "(bob)>hey".to_owned()),
            (chat_type::CHANNEL, "3:bob> hi".to_owned()),
            (chat_type::ARENA, "(local) zonechat: Player".to_owned()),
        ]
    );
    assert!(out.iter().any(|d| d == &[s2c::kind::LOGIN_TEXT, b'x', 0]));

    // a bad password, then the biller kicks the player out
    let q = h.start_login("other", "bad", false);
    h.tick(1);
    let qcid = login_cid(&s);
    assert_ne!(qcid, cid);
    let mut bad = vector("login_invalidpw");
    bad[2..6].copy_from_slice(&qcid.to_le_bytes());
    push(&s, LinkEvent::Packet(bad));
    h.tick(10);
    assert_eq!(
        h.login_code(q),
        Some(oss_server::modules::core::auth_code::BAD_PASSWORD)
    );

    let mut kick = vector("kickout");
    kick[1..5].copy_from_slice(&cid.to_le_bytes());
    push(&s, LinkEvent::Packet(kick));
    h.tick(50);
    let logoff: Vec<Vec<u8>> = sent(&s).into_iter().filter(|d| d[0] == 0x05).collect();
    assert_eq!(logoff.len(), 1);
    assert_eq!(logoff[0].len(), 15, "score unchanged: logoff without Score");
    assert_eq!(&logoff[0][1..5], &cid.to_le_bytes());

    // losing the biller: retry after Billing:RetryInterval
    push(&s, LinkEvent::Disconnected);
    h.tick(1);
    assert_eq!(
        oss_server::modules::billing_ssc::link_state(&h.zone),
        LinkState::Retry
    );
    h.tick(520);
    assert_eq!(s.lock().expect("lock").connects, 2);
}

#[test]
fn logoff_packets_match_asss() {
    // the zone's encoder against the ASSS layouts
    let full = ServerToBiller::UserLogoff {
        connection_id: 7,
        reason: 0,
        latency: 12,
        ping: 34,
        loss_s2c: 1,
        loss_c2s: 2,
        score: Some(oss_proto::billing::PlayerScore {
            kills: 10,
            deaths: 3,
            flags: 2,
            points: 1234,
            flag_points: 56,
        }),
    };
    assert_eq!(full.to_bytes(), vector("logoff_full"));
    let ServerToBiller::UserLogoff { score, .. } = &full else {
        unreachable!()
    };
    let mut short = full.clone();
    if let ServerToBiller::UserLogoff { score: s, .. } = &mut short {
        *s = None;
    }
    assert!(score.is_some());
    assert_eq!(short.to_bytes(), vector("logoff_noscore"));
    assert_eq!(
        ServerToBiller::decode(&vector("logoff_noscore")).expect("decode"),
        short
    );
    assert_eq!(ServerToBiller::Ping.to_bytes(), vector("ping"));
}

// ---- end to end ---------------------------------------------------------------

fn wait(zones: &mut [&mut H], mut done: impl FnMut(&mut [&mut H]) -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        for h in zones.iter_mut() {
            h.tick(1);
        }
        if done(zones) {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let states: Vec<_> = zones
        .iter()
        .map(|h| oss_server::modules::billing_ssc::link_state(&h.zone))
        .collect();
    panic!("timed out; link states {states:?}");
}

fn e2e_zone(biller: SocketAddr, server_id: u32) -> H {
    e2e_zone_pw(biller, server_id, "secret")
}

fn e2e_zone_pw(biller: SocketAddr, server_id: u32, pw: &str) -> H {
    let g = format!(
        "[Chat]\nMessageReliable = 1\n[Billing]\nIP = {}\nPort = {}\nServerID = {server_id}\n\
         ScoreID = 1\nServerName = zone{server_id}\nPassword = {pw}\n",
        biller.ip(),
        biller.port()
    );
    H::new(&g)
}

fn find_text(pkts: &[Vec<u8>], want: &str) -> bool {
    chats(pkts).iter().any(|(_, t)| t == want)
}

#[test]
fn two_zones_through_oss_biller() {
    use oss_biller::{Biller, BillerConfig, BillerHandle, Registration, Store};
    let biller = BillerHandle::spawn(
        ([127, 0, 0, 1], 0).into(),
        Biller::new(
            Store::in_memory().expect("db"),
            BillerConfig {
                password: Some("secret".into()),
                registration: Registration::Ask,
                ..BillerConfig::default()
            },
        ),
    )
    .expect("biller");
    let mut a = e2e_zone(biller.addr(), 1);
    let mut b = e2e_zone(biller.addr(), 2);
    let up = |hs: &mut [&mut H]| {
        hs.iter()
            .all(|h| oss_server::modules::billing_ssc::link_state(&h.zone) == LinkState::LoggedIn)
    };
    wait(&mut [&mut a, &mut b], up);

    // an unknown name is asked to register; then it is created
    let p = a.start_login("alice", "apw", false);
    let mut code = None;
    wait(&mut [&mut a], |hs| {
        code = hs[0].login_code(p);
        code.is_some()
    });
    assert_eq!(code, Some(oss_server::modules::core::auth_code::NEW_NAME));
    let alice = a.start_login("alice", "apw", true);
    let bob = b.start_login("bob", "bpw", true);
    let (mut ca, mut cb) = (None, None);
    wait(&mut [&mut a, &mut b], |hs| {
        ca = ca.or_else(|| hs[0].login_code(alice));
        cb = cb.or_else(|| hs[1].login_code(bob));
        ca.is_some() && cb.is_some()
    });
    assert_eq!((ca, cb), (Some(0), Some(0)));
    a.enter(alice);
    b.enter(bob);

    // chat channels across zones
    a.chat(alice, chat_type::PUBLIC, 0, "?chat=lobby");
    b.chat(bob, chat_type::PUBLIC, 0, "?chat=other,lobby");
    let mut got = Vec::new();
    wait(&mut [&mut a, &mut b], |hs| {
        got.extend(hs[1].take(bob));
        find_text(&got, "lobby: alice,bob")
    });
    a.chat(alice, chat_type::CHANNEL, 0, "hello all");
    got.clear();
    wait(&mut [&mut a, &mut b], |hs| {
        got.extend(hs[1].take(bob));
        find_text(&got, "2:alice> hello all")
    });

    // remote private message, and one to nobody
    a.take(alice);
    b.chat(bob, chat_type::REMOTE_PRIVATE, 0, ":alice:psst");
    b.chat(bob, chat_type::REMOTE_PRIVATE, 0, ":nobody:psst");
    let (mut ga, mut gb) = (Vec::new(), Vec::new());
    wait(&mut [&mut a, &mut b], |hs| {
        ga.extend(hs[0].take(alice));
        gb.extend(hs[1].take(bob));
        find_text(&ga, "(bob)>psst") && find_text(&gb, "nobody is not online.")
    });

    // squads
    a.chat(alice, chat_type::PUBLIC, 0, "?squadcreate=Hawks:sqpw");
    b.chat(bob, chat_type::PUBLIC, 0, "?squadjoin=hawks:wrong");
    let (mut ga, mut gb) = (Vec::new(), Vec::new());
    wait(&mut [&mut a, &mut b], |hs| {
        ga.extend(hs[0].take(alice));
        gb.extend(hs[1].take(bob));
        find_text(&ga, "Squad Hawks created. It shows from your next login.")
            && find_text(&gb, "Wrong squad password.")
    });
    b.chat(bob, chat_type::PUBLIC, 0, "?squadjoin=hawks:sqpw");
    b.chat(bob, chat_type::PUBLIC, 0, "?squadlist");
    b.chat(bob, chat_type::PUBLIC, 0, "?find alice");
    let mut gb = Vec::new();
    wait(&mut [&mut a, &mut b], |hs| {
        gb.extend(hs[1].take(bob));
        find_text(&gb, "Hawks: alice(online), bob(online)") && find_text(&gb, "alice is in zone1")
    });

    // logging in again elsewhere drops the first session; the squad shows now
    let alice2 = b.start_login("Alice", "apw", false);
    let mut c2 = None;
    wait(&mut [&mut a, &mut b], |hs| {
        c2 = c2.or_else(|| hs[1].login_code(alice2));
        c2.is_some() && hs[0].zone.players.get(alice).is_none()
    });
    assert_eq!(c2, Some(0));
    let pl = b.zone.players.get(alice2).expect("alice");
    assert_eq!((pl.name.as_str(), pl.squad.as_str()), ("alice", "Hawks"));

    // wrong password
    let bad = a.start_login("bob", "nope", false);
    let mut c3 = None;
    wait(&mut [&mut a, &mut b], |hs| {
        c3 = hs[0].login_code(bad);
        c3.is_some()
    });
    assert_eq!(c3, Some(oss_server::modules::core::auth_code::BAD_PASSWORD));

    // a zone with the wrong biller password is dropped
    let mut c = e2e_zone_pw(biller.addr(), 3, "wrong");
    wait(&mut [&mut c], |hs| {
        oss_server::modules::billing_ssc::link_state(&hs[0].zone) == LinkState::Retry
    });
    biller.stop();
}

/// A 23-character account name: SubSpace 1.34's name box takes 23, and so
/// does the biller's login reply.
const LONG: &str = "Abcdefghijklmnopqrs1234";

/// The biller is sent the name exactly as the client typed it: not cleaned
/// and not cut to 19, both of which ASSS does. A cleaned or cut name is a
/// different account, so either would keep someone out of their own. What a
/// name may hold is the biller's to decide.
#[test]
fn the_biller_is_sent_the_name_as_typed() {
    let (mut h, s) = scripted();
    h.tick(10);
    push(&s, LinkEvent::Connected);
    h.tick(1);
    push(&s, LinkEvent::Packet(vec![0x33, b'i', b'd']));
    h.tick(1);
    sent(&s);
    for (typed, want) in [
        ("  Ab:c\u{1}  d\u{e9}e ", "  Ab:c\u{1}  d\u{e9}e "),
        (LONG, LONG),
        ("Abcdefghijklmnopqrs12345678", "Abcdefghijklmnopqrs12345678"),
    ] {
        h.start_login(typed, "pw", false);
        h.tick(1);
        let names: Vec<Vec<u8>> = sent(&s)
            .iter()
            .filter_map(|d| match ServerToBiller::decode(d) {
                Ok(ServerToBiller::UserLogin(l)) => Some(l.name.as_bytes().to_vec()),
                _ => None,
            })
            .collect();
        assert_eq!(names, vec![want.as_bytes().to_vec()], "typed {typed:?}");
    }
}

/// The scripted biller's answer to the login with connection id `cid`:
/// accepted, as the account `name`.
fn login_reply(cid: u32, name: &str) -> Vec<u8> {
    BillerToServer::UserLogin(BillerLogin {
        result: login_result::OK,
        connection_id: cid,
        name: FixedStr::new(name.as_bytes()),
        user_id: 77,
        score: Some(PlayerScore::default()),
        ..BillerLogin::default()
    })
    .to_bytes()
}

/// A scripted biller with its link up, and `name` logged in through it.
fn scripted_with(name: &str) -> (H, Arc<Mutex<Script>>, PlayerId) {
    let (mut h, s) = scripted();
    h.tick(10);
    push(&s, LinkEvent::Connected);
    h.tick(1);
    push(&s, LinkEvent::Packet(vec![0x33, b'i', b'd']));
    h.tick(1);
    sent(&s);
    let p = login_as(&mut h, &s, name);
    (h, s, p)
}

/// Logs `name` in through the scripted biller, which accepts it as is.
fn login_as(h: &mut H, s: &Arc<Mutex<Script>>, name: &str) -> PlayerId {
    let p = h.start_login(name, "pw", false);
    h.tick(1);
    push(s, LinkEvent::Packet(login_reply(login_cid(s), name)));
    h.tick(10);
    p
}

/// The zone's own duplicate-login check finds the earlier copy of a
/// 23-character player and puts it out. Our biller drops an account's older
/// session itself, which would hide the zone's check, so this runs against
/// a scripted biller that does not. The arena is still shown 19 characters
/// of the name.
#[test]
fn a_second_login_with_a_23_character_name_replaces_the_first() {
    let (mut h, s, first) = scripted_with(LONG);
    assert_eq!(h.login_code(first), Some(0));
    {
        let pl = h.zone.players.get(first).expect("first");
        assert_eq!(pl.name, LONG);
        let shown = oss_server::modules::arenaman::player_data(pl).name;
        assert_eq!(shown.as_bytes(), &LONG.as_bytes()[..19]);
    }
    let second = login_as(&mut h, &s, LONG);
    for _ in 0..500 {
        if h.zone.players.get(first).is_none() {
            break;
        }
        h.tick(1);
    }
    assert!(
        h.zone.players.get(first).is_none(),
        "the first copy is put out"
    );
    assert_eq!(h.login_code(second), Some(0));
    assert_eq!(
        h.zone.players.get(second).map(|p| p.name.as_str()),
        Some(LONG)
    );
}

/// A remote private message to a 23-character player in the same zone is
/// delivered by the zone, not handed to the biller: the typed target is cut
/// no shorter than the name the zone keeps.
#[test]
fn a_23_character_name_is_found_in_the_same_zone() {
    let (mut h, s, long) = scripted_with(LONG);
    let other = login_as(&mut h, &s, "Other");
    h.enter(long);
    h.enter(other);
    sent(&s);
    h.chat(
        other,
        chat_type::REMOTE_PRIVATE,
        0,
        &format!(":{LONG}:psst"),
    );
    h.tick(5);
    assert!(find_text(&h.take(long), "(Other)>psst"));
    let to_biller = sent(&s)
        .iter()
        .filter(|d| {
            matches!(
                ServerToBiller::decode(d),
                Ok(ServerToBiller::UserRemotePrivate { .. })
            )
        })
        .count();
    assert_eq!(to_biller, 0, "delivered here, not by way of the biller");
}

/// The zone and the biller are two zones and a biller apart here, so every
/// step of a remote private message to and from a 23-character player is
/// exercised: the biller routes on the whole name, so the zone has to know
/// the player by the whole name too, in both directions.
#[test]
fn a_23_character_name_sends_and_receives_remote_private_messages() {
    use oss_biller::{Biller, BillerConfig, BillerHandle, Registration, Store};
    let biller = BillerHandle::spawn(
        ([127, 0, 0, 1], 0).into(),
        Biller::new(
            Store::in_memory().expect("db"),
            BillerConfig {
                password: Some("secret".into()),
                registration: Registration::Ask,
                ..BillerConfig::default()
            },
        ),
    )
    .expect("biller");
    let mut a = e2e_zone(biller.addr(), 1);
    let mut b = e2e_zone(biller.addr(), 2);
    let up = |hs: &mut [&mut H]| {
        hs.iter()
            .all(|h| oss_server::modules::billing_ssc::link_state(&h.zone) == LinkState::LoggedIn)
    };
    wait(&mut [&mut a, &mut b], up);

    let long = a.start_login(LONG, "lpw", true);
    let bob = b.start_login("bob", "bpw", true);
    let (mut cl, mut cb) = (None, None);
    wait(&mut [&mut a, &mut b], |hs| {
        cl = cl.or_else(|| hs[0].login_code(long));
        cb = cb.or_else(|| hs[1].login_code(bob));
        cl.is_some() && cb.is_some()
    });
    assert_eq!((cl, cb), (Some(0), Some(0)));
    a.enter(long);
    b.enter(bob);
    {
        let pl = a.zone.players.get(long).expect("long");
        assert_eq!(pl.name, LONG, "the zone knows the player by the whole name");
        assert_eq!(
            pl.send_name,
            &LONG[..19],
            "the arena is shown 19 characters"
        );
    }

    // into the long-named player's zone, addressed by the whole name
    b.chat(bob, chat_type::REMOTE_PRIVATE, 0, &format!(":{LONG}:psst"));
    let mut ga = Vec::new();
    wait(&mut [&mut a, &mut b], |hs| {
        ga.extend(hs[0].take(long));
        find_text(&ga, "(bob)>psst")
    });

    // out of it, and the reply goes back to the name the receiver was shown
    a.chat(long, chat_type::REMOTE_PRIVATE, 0, ":bob:hello");
    let mut gb = Vec::new();
    let mut sender = None;
    wait(&mut [&mut a, &mut b], |hs| {
        gb.extend(hs[1].take(bob));
        sender = chats(&gb).iter().find_map(|(_, t)| {
            t.strip_prefix('(')
                .and_then(|r| r.strip_suffix(")>hello"))
                .map(str::to_owned)
        });
        sender.is_some()
    });
    let sender = sender.expect("sender");
    assert_eq!(
        sender, LONG,
        "the sender's name in (sender)> is the whole name"
    );
    b.chat(
        bob,
        chat_type::REMOTE_PRIVATE,
        0,
        &format!(":{sender}:back"),
    );
    let mut ga = Vec::new();
    wait(&mut [&mut a, &mut b], |hs| {
        ga.extend(hs[0].take(long));
        find_text(&ga, "(bob)>back")
    });

    // and the biller can find them to say a name is not online
    a.chat(long, chat_type::REMOTE_PRIVATE, 0, ":nobody:psst");
    let mut ga = Vec::new();
    wait(&mut [&mut a, &mut b], |hs| {
        ga.extend(hs[0].take(long));
        find_text(&ga, "nobody is not online.")
    });
    biller.stop();
}

/// oss-biller refuses a new account whose name has a colon or a control
/// character, and nothing else past the first character: `%` and `,` are
/// allowed, because the original clients show no rule against them. An
/// account that already has a refused name still logs in, through a zone
/// too, because the zone sends the biller the name as typed.
#[test]
fn the_biller_refuses_a_new_name_with_a_colon_or_a_control_character() {
    use oss_biller::{Biller, BillerConfig, BillerHandle, Registration, Store};
    use oss_server::modules::core::auth_code;
    let store = Store::in_memory().expect("db");
    store.create_user("Ab:cd", "xpw", 0).expect("colon");
    store.create_user("Ef\u{1}gh", "ypw", 0).expect("control");
    let biller = BillerHandle::spawn(
        ([127, 0, 0, 1], 0).into(),
        Biller::new(
            store,
            BillerConfig {
                password: Some("secret".into()),
                registration: Registration::Ask,
                ..BillerConfig::default()
            },
        ),
    )
    .expect("biller");
    let mut a = e2e_zone(biller.addr(), 1);
    wait(&mut [&mut a], |hs| {
        oss_server::modules::billing_ssc::link_state(&hs[0].zone) == LinkState::LoggedIn
    });
    let mut code_for = |name: &str, pw: &str, new_user: bool| {
        let p = a.start_login(name, pw, new_user);
        let mut code = None;
        wait(&mut [&mut a], |hs| {
            code = hs[0].login_code(p);
            code.is_some()
        });
        (code, a.zone.players.get(p).map(|x| x.name.clone()))
    };
    for name in ["New%Name", "New,Name"] {
        assert_eq!(
            code_for(name, "pw", true),
            (Some(0), Some(name.to_owned())),
            "{name:?} is created"
        );
    }
    for name in ["New:Name", "New\u{1}Name"] {
        assert_eq!(
            code_for(name, "pw", true).0,
            Some(auth_code::BAD_NAME),
            "{name:?} is refused"
        );
    }
    for (name, pw) in [("Ab:cd", "xpw"), ("Ef\u{1}gh", "ypw")] {
        assert_eq!(
            code_for(name, pw, false),
            (Some(0), Some(name.to_owned())),
            "the existing account {name:?} logs in"
        );
    }
    biller.stop();
}

/// What a logoff actually carries, and when.
///
/// `billing_ssc` sends the player's score at logoff only when it differs
/// from the one it last recorded -- and leaving a **public** arena records
/// it, so an ordinary public-arena logoff sends the short 15-byte packet and
/// the biller learns nothing. ASSS 1.4.4 `core/billing_ssc.c` does the same:
/// `update_score()` compares against `p->pkt.{killpoints,flagpoints,wins,
/// losses,flagscarried}` and `PA_LEAVEARENA` has just set `saved_score` from
/// the same stats. These two tests pin both sides of that, because the
/// difference is invisible from anywhere else.
fn logged_in_player(h: &mut H, s: &Arc<Mutex<Script>>, name: &str) -> PlayerId {
    h.tick(10);
    push(s, LinkEvent::Connected);
    h.tick(1);
    push(s, LinkEvent::Packet(vec![0x33, b'i', b'd']));
    h.tick(1);
    let p = h.start_login(name, "pw", false);
    h.tick(1);
    let mut ok = vector("login_ok");
    ok[2..6].copy_from_slice(&login_cid(s).to_le_bytes());
    push(s, LinkEvent::Packet(ok));
    h.tick(10);
    assert_eq!(h.login_code(p), Some(0));
    p
}

fn logoff_of(h: &mut H, s: &Arc<Mutex<Script>>, p: PlayerId) -> ServerToBiller {
    sent(s);
    core_mod::kick(&mut h.zone, p);
    h.tick(50);
    let mut found: Vec<ServerToBiller> = sent(s)
        .iter()
        .filter(|d| d[0] == 0x05)
        .map(|d| ServerToBiller::decode(d).expect("logoff"))
        .collect();
    assert_eq!(found.len(), 1, "exactly one logoff");
    found.remove(0)
}

#[test]
fn a_public_arena_score_does_not_reach_the_biller() {
    let (mut h, s) = scripted();
    let p = logged_in_player(&mut h, &s, "player");
    h.enter(p); // no arena name: a public arena
    let stats = h.zone.iface::<dyn Stats>().expect("stats");
    stats.set(&mut h.zone, p, stat::KILLS, 1);
    stats.set(&mut h.zone, p, stat::KILL_POINTS, 11);
    assert_eq!(
        h.zone
            .players
            .get(p)
            .map(|x| (x.score.wins, x.score.kill_points)),
        Some((1, 11)),
        "the zone knows the score"
    );
    let ServerToBiller::UserLogoff { score, .. } = logoff_of(&mut h, &s, p) else {
        panic!("not a logoff");
    };
    assert_eq!(
        score, None,
        "a kill in a public arena is not sent: LeaveArena recorded it first"
    );
}

#[test]
fn a_flag_pickup_is_what_lets_a_public_score_through() {
    // The two sides of the comparison read `flags` from different places:
    // the recorded one from `stat::FLAG_PICKUPS`, the current one from the
    // player's `flags_carried`. Any flag picked up and no longer held makes
    // them differ, and then the whole score goes after all.
    let (mut h, s) = scripted();
    let p = logged_in_player(&mut h, &s, "player");
    h.enter(p);
    let stats = h.zone.iface::<dyn Stats>().expect("stats");
    stats.set(&mut h.zone, p, stat::KILLS, 1);
    stats.set(&mut h.zone, p, stat::KILL_POINTS, 11);
    stats.set(&mut h.zone, p, stat::FLAG_PICKUPS, 1);
    let ServerToBiller::UserLogoff { score, .. } = logoff_of(&mut h, &s, p) else {
        panic!("not a logoff");
    };
    let score = score.expect("the score is sent once the flag counts disagree");
    assert_eq!((score.kills, score.points), (1, 11));
    assert_eq!(score.flags, 0, "flags carried, not flags picked up");
}

/// What the biller sends about a player who has left must not reach the next
/// player given the same player id. ASSS used the player id as the biller's
/// connection id, so a kick or message still on its way for the first player
/// landed on the second. Each login now goes to the biller with a connection
/// id of its own, which stops meaning anyone when the player leaves (Subspace
/// Server .NET `BillingUdp.cs` does the same).
#[test]
fn the_biller_cannot_reach_the_next_player_given_a_leavers_id() {
    let (mut h, s) = scripted();
    let first = logged_in_player(&mut h, &s, "first");
    let first_cid = connection_id_of_logoff(&mut h, &s, first);
    h.tick(200);
    assert!(h.zone.players.get(first).is_none(), "slot freed");

    // the next player is given the same player id, and a new connection id
    let second = h.start_login("second", "pw", false);
    assert_eq!(second, first, "the player id is reused");
    h.tick(1);
    let second_cid = login_cid(&s);
    assert_ne!(second_cid, first_cid);
    let mut ok = vector("login_ok");
    ok[2..6].copy_from_slice(&second_cid.to_le_bytes());
    push(&s, LinkEvent::Packet(ok));
    h.tick(10);
    assert_eq!(h.login_code(second), Some(0));
    h.enter(second);

    // the biller, late, still acting on the first player: none of it lands
    let mut kick = vector("kickout");
    kick[1..5].copy_from_slice(&first_cid.to_le_bytes());
    push(&s, LinkEvent::Packet(kick));
    push(
        &s,
        LinkEvent::Packet(
            BillerToServer::ArenaMessage {
                connection_id: first_cid,
                text: b"meant for first".to_vec(),
            }
            .to_bytes(),
        ),
    );
    push(
        &s,
        LinkEvent::Packet(
            BillerToServer::UserPacket {
                connection_id: first_cid,
                data: vec![s2c::kind::LOGIN_TEXT, b'x', 0],
            }
            .to_bytes(),
        ),
    );
    h.tick(200);
    assert!(
        h.zone.players.get(second).is_some(),
        "the second player was kicked by the biller's kick of the first"
    );
    let out = h.take(second);
    assert!(chats(&out).is_empty(), "{:?}", chats(&out));
    assert!(!out.iter().any(|d| d[0] == s2c::kind::LOGIN_TEXT));

    // what the biller sends for the second player's own id still arrives
    push(
        &s,
        LinkEvent::Packet(
            BillerToServer::ArenaMessage {
                connection_id: second_cid,
                text: b"meant for second".to_vec(),
            }
            .to_bytes(),
        ),
    );
    h.tick(1);
    assert_eq!(
        chats(&h.take(second)),
        vec![(chat_type::ARENA, "meant for second".to_owned())]
    );
}

/// Kicks `p` and returns the connection id its logoff named.
fn connection_id_of_logoff(h: &mut H, s: &Arc<Mutex<Script>>, p: PlayerId) -> u32 {
    match logoff_of(h, s, p) {
        ServerToBiller::UserLogoff { connection_id, .. } => connection_id,
        other => panic!("not a logoff: {other:?}"),
    }
}

/// A `Billing:Password` the connect packet can't carry whole stops the zone
/// at start-up, saying why, rather than being cut and failing every login.
/// The field is 32 bytes, NUL-terminated, so 31 is the most that fits.
#[test]
fn a_billing_password_the_zone_cannot_send_whole_stops_it_at_start_up() {
    let global = |pw: &str| {
        format!(
            "[Billing]\nIP = 127.0.0.1\nPort = 1850\nServerID = 1\nServerName = z\n\
             Password = {pw}\n"
        )
    };
    let limit = oss_server::modules::billing_ssc::PASSWORD_MAX;
    assert_eq!(limit, 31);
    assert!(try_zone(&global(&"p".repeat(limit))).is_ok());
    // Counted in bytes as written: UTF-8 `é` is two, so 15 fit and 16 don't.
    assert!(try_zone(&global(&"\u{e9}".repeat(15))).is_ok());
    for (what, pw) in [
        ("32 bytes", "p".repeat(limit + 1)),
        ("32 bytes of UTF-8", "\u{e9}".repeat(16)),
    ] {
        let err = match try_zone(&global(&pw)) {
            Ok(_) => panic!("{what}: the zone started"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("Billing:Password"), "{what}: {err}");
        assert!(
            !err.contains(&pw),
            "{what}: the message echoes the password"
        );
    }
    let err = try_zone(&global(&"p".repeat(48)))
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err.contains("48 bytes") && err.contains("at most 31"),
        "{err}"
    );
}

/// The longest password both sides accept is one they agree on: a zone with
/// a 31-byte `Billing:Password` logs in to `oss-biller` given the same 31,
/// and a password that is not ASCII is counted and compared the same way by
/// both.
#[test]
fn a_31_byte_billing_password_logs_in_to_oss_biller() {
    use oss_biller::{Biller, BillerConfig, BillerHandle, Store, ZONE_PASSWORD_MAX, zone_password};
    assert_eq!(
        ZONE_PASSWORD_MAX,
        oss_server::modules::billing_ssc::PASSWORD_MAX
    );
    // Both given the same text, as an operator writes it in global.conf and
    // in the biller's password file: 31 ASCII bytes, and 30 bytes of UTF-8.
    for pw in ["k".repeat(31), "\u{e9}".repeat(15)] {
        let biller = BillerHandle::spawn(
            ([127, 0, 0, 1], 0).into(),
            Biller::new(
                Store::in_memory().expect("db"),
                BillerConfig {
                    password: Some(zone_password(pw.as_bytes()).expect("fits")),
                    ..BillerConfig::default()
                },
            ),
        )
        .expect("biller");
        let mut z = e2e_zone_pw(biller.addr(), 1, &pw);
        wait(&mut [&mut z], |hs| {
            oss_server::modules::billing_ssc::link_state(&hs[0].zone) == LinkState::LoggedIn
        });
        biller.stop();
    }
}

// ---- the registration form ------------------------------------------------------

/// A filled-in registration form. Every value is invented.
fn invented_form() -> c2s::Registration {
    c2s::Registration {
        real_name: FixedStr::new(b"Invented Person"),
        email: FixedStr::new(b"pilot@example.invalid"),
        city: FixedStr::new(b"Testtown"),
        state: FixedStr::new(b"Nowhereshire"),
        sex: b'F',
        age: 33,
        from_home: 1,
        from_work: 0,
        from_school: 1,
        ..c2s::Registration::default()
    }
}

/// The registration forms the zone has passed on to the biller since
/// [`sent`] was last called.
fn forms_sent(s: &Arc<Mutex<Script>>) -> Vec<Vec<u8>> {
    sent(s)
        .iter()
        .filter_map(|d| match ServerToBiller::decode(d) {
            Ok(ServerToBiller::UserDemographics { data, .. }) => Some(data),
            _ => None,
        })
        .collect()
}

/// The biller's login answers that make the zone ask the client for its
/// registration form, by the form byte in the login reply: 6, ASSS's and
/// SSBilling2's number for it, and 8, which Subspace Server .NET asks on as
/// well. Every one of them lets the player in. The form that comes back is
/// passed on to the biller once.
#[test]
fn the_zone_asks_for_the_form_when_the_biller_answers_6_or_8() {
    for (result, asks) in [(login_result::OK, false), (6, true), (8, true)] {
        let (mut h, s) = scripted();
        h.tick(10);
        push(&s, LinkEvent::Connected);
        h.tick(1);
        push(&s, LinkEvent::Packet(vec![0x33, b'i', b'd']));
        h.tick(1);
        sent(&s);
        let p = h.start_login("Former", "pw", false);
        h.tick(1);
        let reply = BillerToServer::UserLogin(BillerLogin {
            result,
            connection_id: login_cid(&s),
            name: FixedStr::new(b"Former"),
            user_id: 77,
            score: Some(PlayerScore::default()),
            ..BillerLogin::default()
        });
        push(&s, LinkEvent::Packet(reply.to_bytes()));
        h.tick(10);
        let r = h.login_reply(p).expect("login reply");
        assert_eq!(r.code, 0, "result {result} lets the player in");
        assert_eq!(r.demo_data != 0, asks, "result {result}");
        assert_eq!(
            oss_server::modules::billing_ssc::asks_for_registration_form(result),
            asks
        );

        let form = invented_form();
        h.send_form(p, &form);
        h.send_form(p, &form);
        h.tick(2);
        let mut whole = Vec::new();
        form.encode(&mut whole);
        assert_eq!(forms_sent(&s), vec![whole[1..].to_vec()], "result {result}");
    }
}

/// A database file in the temporary directory, removed with its WAL files
/// when dropped.
struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Self(std::env::temp_dir().join(format!(
            "oss-server-billing-{tag}-{}-{nanos}.db",
            std::process::id()
        )))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// End to end through `oss-biller`: a name created at the zone is asked for
/// its registration form, the form is stored with every field, and the next
/// login is not asked again. An account made before has no form on file, so
/// it is asked too, at its next login, as SSBilling2 asks.
#[test]
fn a_new_account_is_asked_for_its_form_and_oss_biller_stores_it() {
    use oss_biller::{Biller, BillerConfig, BillerHandle, Registration, Store};
    let file = TempDb::new("regform");
    let older = Store::open(&file.0)
        .expect("db")
        .create_user("Earlier", "epw", 0)
        .expect("account made before");
    let biller = BillerHandle::spawn(
        ([127, 0, 0, 1], 0).into(),
        Biller::new(
            Store::open(&file.0).expect("db"),
            BillerConfig {
                password: Some("secret".into()),
                registration: Registration::Ask,
                ..BillerConfig::default()
            },
        ),
    )
    .expect("biller");
    let mut z = e2e_zone(biller.addr(), 1);
    wait(&mut [&mut z], |hs| {
        oss_server::modules::billing_ssc::link_state(&hs[0].zone) == LinkState::LoggedIn
    });

    let reply = |z: &mut H, p: PlayerId| {
        let mut r = None;
        wait(&mut [z], |hs| {
            r = hs[0].login_reply(p);
            r.is_some()
        });
        r.expect("login reply")
    };

    // The new name is offered, created, let in and asked for the form.
    let p = z.start_login("Newcomer", "npw", false);
    assert_eq!(
        reply(&mut z, p).code,
        oss_server::modules::core::auth_code::NEW_NAME
    );
    let p = z.start_login("Newcomer", "npw", true);
    let r = reply(&mut z, p);
    assert_eq!((r.code, r.demo_data), (0, 1));
    z.send_form(p, &invented_form());
    let mut stored = None;
    wait(&mut [&mut z], |_| {
        let s = Store::open(&file.0).expect("db");
        let id = s.user("Newcomer").expect("q").expect("account").id;
        stored = s.registration(id).expect("q");
        stored.is_some()
    });

    // Logged in again, it is not asked: the form is on file.
    let again = z.start_login("Newcomer", "npw", false);
    let r = reply(&mut z, again);
    assert_eq!((r.code, r.demo_data), (0, 0));

    // The account made before has no form, so it is asked.
    let p = z.start_login("Earlier", "epw", false);
    let r = reply(&mut z, p);
    assert_eq!((r.code, r.demo_data), (0, 1));
    biller.stop();

    let f = stored.expect("stored");
    assert!(f.received.is_some());
    assert_eq!(
        (
            f.real_name.as_str(),
            f.email.as_str(),
            f.city.as_str(),
            f.state.as_str()
        ),
        (
            "Invented Person",
            "pilot@example.invalid",
            "Testtown",
            "Nowhereshire"
        )
    );
    assert_eq!((f.sex, f.age), (b'F', 33));
    assert_eq!(
        (f.from_home, f.from_work, f.from_school),
        (true, false, true)
    );
    assert_eq!(f.processor, 0);
    assert!(f.win_owner.is_empty() && f.win_org.is_empty());
    assert!(f.hardware.iter().all(String::is_empty));
    let s = Store::open(&file.0).expect("reopen");
    assert!(!s.has_registration(older.id).expect("q"));
}
