//! What the log holds of a command: its name always, its parameters unless
//! they carry a password.
//!
//! Every line the zone writes is captured, at every level, in the form a zone
//! owner reads it. A password is looked for in the whole of it, not only in
//! the command's own line.

use std::sync::{Arc, Mutex};

use oss_proto::Packet;
use oss_proto::c2s::{self, GoArena, Login};
use oss_proto::common::chat_type;
use oss_proto::s2c::ChatBody;
use oss_proto::wire::FixedStr;

use oss_server::commands::{log_as_typed, log_hidden};
use oss_server::config::MemSource;
use oss_server::modules::auth_file::hash_password;
use oss_server::modules::capman::Groups;
use oss_server::modules::core as core_mod;
use oss_server::net::Loopback;
use oss_server::player::{ClientKind, PlayerId};
use oss_server::registry::Owner;
use oss_server::runtime::ServerBuilder;
use oss_server::time::Ticks;
use oss_server::zone::Zone;

/// The group password `?grplogin` takes here.
const GROUP_PW: &str = "gp-Vt4Nw8";
/// A password nothing accepts, and one to change to.
const OTHER_PW: &str = "op-Rm9Jb3";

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

struct H {
    zone: Zone,
    lo: Loopback,
    t: u64,
    bob: PlayerId,
}

impl H {
    fn new() -> Self {
        Self::with_commands(&[
            "version",
            "grplogin",
            "passwd",
            "local_password",
            "set_local_password",
            "setg",
            "seta",
        ])
    }

    /// A zone with one authenticated player, `bob`, in its arena, who may use
    /// `commands`.
    fn with_commands(commands: &[&str]) -> Self {
        let caps: String = commands
            .iter()
            .flat_map(|c| ["cmd", "privcmd"].map(|p| format!("{p}_{c}\n")))
            .collect();
        let src = MemSource::new([
            ("conf/global.conf", "[General]\n".to_owned()),
            (
                "conf/passwd.conf",
                format!("[Users]\nbob = {}\n", hash_password("bob", "secret")),
            ),
            ("conf/groupdef.conf", format!("[default]\n{caps}")),
            (
                "conf/staff.conf",
                format!("[GroupPasswords]\nsysop = {GROUP_PW}\n"),
            ),
            (
                "arenas/(default)/arena.conf",
                "[Modules]\nAttachModules = \n".to_owned(),
            ),
        ]);
        let mut zone = ServerBuilder::with_source(src).build_zone().expect("zone");
        let bob = core_mod::new_connection(&mut zone, ClientKind::Vie, None).expect("slot");
        let mut h = Self {
            zone,
            lo: Loopback::default(),
            t: 0,
            bob,
        };
        h.send(&Login {
            kind: c2s::kind::LOGIN,
            flags: 0,
            name: FixedStr::new(b"bob"),
            password: FixedStr::new(b"secret"),
            machine_id: 1,
            connect_type: 4,
            timezone_bias: 0,
            unknown1: 0,
            client_version: 134,
            field444: 444,
            bound_ip: 0,
            permission_id: 1,
            server_ip: 0,
            bound_port: 0,
            redirect_id: 0,
            using_proxy: 0,
            unused: 0,
            cont_id: None,
        });
        h.send(&GoArena {
            ship: 8,
            x_res: 1024,
            y_res: 768,
            arena_type: -1,
            ..Default::default()
        });
        let p = h.zone.players.get(bob).expect("bob");
        assert!(p.arena.is_some() && p.authenticated, "bob is in the arena");
        h
    }

    fn send(&mut self, pkt: &impl Packet) {
        let mut buf = Vec::new();
        pkt.encode(&mut buf);
        self.zone.handle_packet(self.bob, &buf);
        for _ in 0..10 {
            self.t += 1;
            self.zone.set_now(Ticks(self.t));
            oss_server::timers::run_due(&mut self.zone);
            self.lo.collect(&mut self.zone);
        }
    }

    /// `bob` types `text`; returns everything that was logged meanwhile.
    fn typed(&mut self, kind: u8, text: &str) -> String {
        let buf = LogBuf::default();
        let out = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || out.clone())
            .finish();
        let pid = i16::try_from(self.bob.0).expect("pid");
        tracing::subscriber::with_default(sub, || {
            self.send(&c2s::C2SChat(ChatBody {
                kind,
                sound: 0,
                pid,
                text: text.as_bytes().to_vec(),
            }));
        });
        let log = buf.0.lock().expect("lock").clone();
        String::from_utf8(log).expect("utf-8")
    }

    fn group(&mut self) -> String {
        let g = self.zone.iface::<dyn Groups>().expect("groups");
        g.group(&self.zone, self.bob)
    }
}

/// The one line that records `cmd`, or a failure showing the whole log.
fn command_line<'a>(log: &'a str, cmd: &str) -> &'a str {
    let want = format!("cmd={cmd} ");
    let lines: Vec<&str> = log.lines().filter(|l| l.contains(&want)).collect();
    assert_eq!(lines.len(), 1, "one line for {cmd} in:\n{log}");
    assert!(lines[0].contains("INFO"), "logged by default: {}", lines[0]);
    lines[0]
}

/// The staff password is not in the log, whether it was right or wrong and
/// however the command was typed. The login that worked shows the password
/// really reached the command.
#[test]
fn grplogin_is_logged_without_its_password() {
    for (kind, text, works) in [
        (
            chat_type::PUBLIC,
            format!("?grplogin sysop {GROUP_PW}"),
            true,
        ),
        (
            chat_type::PUBLIC,
            format!("*GrpLogin sysop {GROUP_PW}"),
            true,
        ),
        (
            chat_type::PUBLIC,
            format!("?grplogin=sysop {GROUP_PW}"),
            true,
        ),
        (
            chat_type::PUBLIC,
            format!("?|version|grplogin sysop {GROUP_PW}"),
            true,
        ),
        (
            chat_type::PRIVATE,
            format!("?grplogin sysop {GROUP_PW}"),
            true,
        ),
        (chat_type::FREQ, format!("?grplogin sysop {GROUP_PW}"), true),
        (
            chat_type::PUBLIC,
            format!("?grplogin sysop {OTHER_PW}"),
            false,
        ),
        (chat_type::PUBLIC, format!("?grplogin {GROUP_PW}"), false),
    ] {
        let mut h = H::new();
        let log = h.typed(kind, &text);
        assert_eq!(h.group() == "sysop", works, "{text}");
        assert!(command_line(&log, "grplogin").contains("..."), "{log}");
        for pw in [GROUP_PW, OTHER_PW] {
            assert!(!log.contains(pw), "{text}: the password is logged:\n{log}");
        }
    }
}

/// The backslash form is for the biller only, and a player without the
/// capability is refused: neither line runs the command, or logs what followed
/// its name. Nor does a slip that puts the password in the name.
#[test]
fn a_grplogin_that_does_not_run_does_not_log_its_password() {
    for (commands, text, cmd, why) in [
        (
            &["version", "grplogin"][..],
            "?\\grplogin sysop ",
            "\"grplogin\"",
            "unknown command",
        ),
        (
            &["version", "grplogin"],
            "?grplogin:",
            "\"grplogin\"",
            "unknown command",
        ),
        (
            &["version"],
            "?grplogin sysop ",
            "grplogin",
            "permission denied",
        ),
    ] {
        let mut h = H::with_commands(commands);
        let log = h.typed(chat_type::PUBLIC, &format!("{text}{GROUP_PW}"));
        assert_ne!(h.group(), "sysop", "{text}");
        assert!(
            log.contains(why) && log.contains(&format!("cmd={cmd}")),
            "{text}:\n{log}"
        );
        assert!(
            !log.to_lowercase().contains(&GROUP_PW.to_lowercase()),
            "{text}:\n{log}"
        );
    }
}

/// The commands that change a player's own password. The hash in the password
/// file shows the first two really set it.
#[test]
fn a_new_local_password_is_not_logged() {
    for (cmd, sets) in [
        ("passwd", true),
        ("local_password", true),
        ("set_local_password", false),
    ] {
        let mut h = H::new();
        h.lo.take(h.bob);
        let log = h.typed(chat_type::PUBLIC, &format!("?{cmd} {OTHER_PW}"));
        let told =
            h.lo.take(h.bob)
                .iter()
                .any(|(d, _)| d.windows(12).any(|w| w == b"Password set"));
        assert_eq!(told, sets, "{cmd}");
        assert!(command_line(&log, cmd).contains("..."), "{log}");
        assert!(!log.contains(OTHER_PW), "{cmd}:\n{log}");
    }
}

/// Two modules may register one name. One that hides its parameters is not
/// undone by one that does not, whichever came first.
#[test]
fn a_shared_name_is_logged_as_the_stricter_module_says() {
    for hidden_first in [true, false] {
        let mut h = H::new();
        for hide in [hidden_first, !hidden_first] {
            let log = if hide { log_hidden } else { log_as_typed };
            h.zone
                .add_command_logged(Owner(9999), "version", None, None, log, |_, _| {});
        }
        let log = h.typed(chat_type::PUBLIC, &format!("?version {OTHER_PW}"));
        assert!(command_line(&log, "version").contains("..."), "{log}");
        assert!(!log.contains(OTHER_PW), "{log}");
    }
}

/// `?setg` and `?seta` keep saying which setting was changed, and to what
/// unless it is a secret. One that names a secret but is written wrong is
/// hidden whole.
#[test]
fn a_secret_setting_is_logged_by_name_only() {
    for cmd in ["setg", "seta"] {
        for (typed, logged) in [
            (
                format!("Billing:Password={OTHER_PW}"),
                "Billing:Password=...",
            ),
            (
                format!("-t Directory:Password={OTHER_PW}"),
                "-t Directory:Password=...",
            ),
            (
                format!("-tdirectory:password={OTHER_PW}"),
                "-t Directory:Password=...",
            ),
            (format!("admin:TOKEN:{OTHER_PW}"), "Admin:Token=..."),
            (
                format!("Billing:Password=a:b=c{OTHER_PW}"),
                "Billing:Password=...",
            ),
            (
                format!("Billing:Password={OTHER_PW} and more"),
                "Billing:Password=...",
            ),
            (format!("Billing:Password {OTHER_PW}"), "..."),
            (format!("Billing:Password {OTHER_PW}=x"), "..."),
            (format!("Password={OTHER_PW}"), "..."),
            // the section or the key left out: what parses as the name of the
            // setting is the password
            (format!("Password:{OTHER_PW}=x"), "..."),
            (format!("Password:{OTHER_PW}:"), "..."),
            (format!("Password={OTHER_PW}:b:c"), "..."),
            (format!("Password=a:{OTHER_PW}:c"), "..."),
            // a slip in the key
            (format!("Billing:Pasword={OTHER_PW}"), "..."),
            (format!("-t Billing:Pasword={OTHER_PW}"), "..."),
        ] {
            let mut h = H::new();
            let log = h.typed(chat_type::PUBLIC, &format!("?{cmd} {typed}"));
            let line = command_line(&log, cmd);
            assert!(line.contains(&format!("params=\"{logged}\"")), "{line}");
            assert!(!log.contains(OTHER_PW), "{typed}:\n{log}");
        }
    }
}

/// The control for the tests above: parameters that are no secret are still
/// logged whole, so an absent password is not an absent log.
#[test]
fn other_parameters_are_still_logged() {
    let mut h = H::new();
    let log = h.typed(chat_type::PUBLIC, "?setg Misc:BounceFactor=22");
    assert!(command_line(&log, "setg").contains("params=\"Misc:BounceFactor=22\""));
    let log = h.typed(chat_type::PUBLIC, "?version some words");
    assert!(command_line(&log, "version").contains("params=\"some words\""));
}
