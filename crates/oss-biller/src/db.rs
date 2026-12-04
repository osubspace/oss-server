//! SQLite storage: accounts, scores and squads.
//!
//! # Passwords
//!
//! Account and squad passwords are stored as Argon2id hashes in PHC string
//! format (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`), so each hash carries the
//! parameters it was made with and they can be raised later without another
//! migration: a hash made with older parameters still verifies, and is
//! replaced with one made with the current ones at the next successful login
//! or squad join.
//!
//! Databases written before that change hold salted SHA-256 iterated 4096
//! times. Those rows are marked by the `pw_format` column (added on open, see
//! [`Store::open`]) and keep working: the old verifier is kept for them, and
//! the first time one verifies its password is re-hashed with Argon2id and
//! stored. A wrong password changes nothing.
//!
//! # Registration forms
//!
//! The registration form a client sends when its zone asks (C2S `0x17`,
//! which the zone passes on as S2B `0x0D`) is kept in the `registrations`
//! table, one row per account: every field in a column of its own, and the
//! form as it arrived in `form`. It is personal data -- an e-mail address,
//! a real name, a town -- so it is never written to the log, and
//! [`RegistrationForm`]'s `Debug` shows none of it. Only someone who can
//! read the database file can read it, which `oss-biller --show NAME` does.
//!
//! Databases written before the table existed kept the form in
//! `users.demographics`, as received. Opening one moves each such form into
//! the table and empties that column, in one transaction (see
//! [`Store::open`]); the column itself is left in place, unused.

use std::fmt;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use oss_proto::Packet;
use oss_proto::c2s::Registration;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

/// Storage errors.
pub type Result<T> = rusqlite::Result<T>;

/// One account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// User id.
    pub id: u32,
    /// Name as first registered.
    pub name: String,
    /// When the account was created (Unix seconds).
    pub created: i64,
    /// Total seconds played.
    pub seconds: u32,
    /// Banner (96 bytes, or empty).
    pub banner: Vec<u8>,
    /// Squad, or empty.
    pub squad: String,
    /// `?chat=` channel list, comma separated.
    pub chats: String,
    /// Banned.
    pub banned: bool,
}

/// A squad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Squad {
    /// Name as created.
    pub name: String,
    /// Owner's user id.
    pub owner: u32,
}

/// Scores for one score realm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Score {
    /// Kills.
    pub kills: u16,
    /// Deaths.
    pub deaths: u16,
    /// Flags.
    pub flags: u16,
    /// Kill points.
    pub points: u32,
    /// Flag points.
    pub flag_points: u32,
}

/// How many hardware description strings a registration form carries.
pub const HARDWARE_STRINGS: usize = 13;

/// The longest form a zone passes on: C2S `0x17` is 766 bytes, and the zone
/// sends it without its type byte (ASSS `S2B_UserDemographics.Data[765]`).
pub const FORM_MAX: usize = Registration::LEN - 1;

/// One account's registration form, as the client filled it in.
///
/// The first group of fields is what the player typed into the form; the
/// second is what the original clients filled in about the computer
/// (MERVBot's `generateRegForm` names each one). Text is read one character
/// a byte, as the protocol's other text is, up to its first NUL.
///
/// Its `Debug` shows no field: everything here is personal data.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RegistrationForm {
    /// When it arrived (Unix seconds), or `None` for a form moved from an
    /// older database, which did not record that.
    pub received: Option<i64>,
    /// Real name.
    pub real_name: String,
    /// E-mail address.
    pub email: String,
    /// City.
    pub city: String,
    /// State or country.
    pub state: String,
    /// `b'M'`, `b'F'`, or 0 when not given.
    pub sex: u8,
    /// Age, 0 when not given.
    pub age: u8,
    /// Connecting from home.
    pub from_home: bool,
    /// Connecting from work.
    pub from_work: bool,
    /// Connecting from school.
    pub from_school: bool,
    /// Processor type (586 for a Pentium), 0 when not given.
    pub processor: u32,
    /// The Windows registered owner.
    pub win_owner: String,
    /// The Windows registered organisation.
    pub win_org: String,
    /// The hardware description strings, [`HARDWARE_STRINGS`] of them, empty
    /// where none was given.
    pub hardware: Vec<String>,
}

impl fmt::Debug for RegistrationForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationForm").finish_non_exhaustive()
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

impl RegistrationForm {
    /// Reads a form as a zone passes it on: C2S `0x17` without its type byte.
    /// A shorter form is read as if padded with zeros, as ASSS passes on
    /// whatever length arrived; `None` if it is longer than [`FORM_MAX`].
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() > FORM_MAX {
            return None;
        }
        let mut packet = vec![0u8; Registration::LEN];
        packet[0] = Registration::TYPE;
        packet[1..1 + data.len()].copy_from_slice(data);
        let r = Registration::decode(&packet).ok()?;
        Some(Self {
            received: None,
            real_name: latin1(r.real_name.as_bytes()),
            email: latin1(r.email.as_bytes()),
            city: latin1(r.city.as_bytes()),
            state: latin1(r.state.as_bytes()),
            sex: r.sex,
            age: r.age,
            from_home: r.from_home != 0,
            from_work: r.from_work != 0,
            from_school: r.from_school != 0,
            processor: r.processor,
            win_owner: latin1(r.win_owner.as_bytes()),
            win_org: latin1(r.win_org.as_bytes()),
            hardware: r.hardware.iter().map(|h| latin1(h.as_bytes())).collect(),
        })
    }

    /// Whether the player answered nothing at all: no e-mail, name, city,
    /// state, age, sex or place connected from. Such a form is not kept, so
    /// the account is asked again rather than counted as registered for good.
    pub fn is_blank(&self) -> bool {
        [&self.email, &self.real_name, &self.city, &self.state]
            .iter()
            .all(|s| s.trim().is_empty())
            && self.age == 0
            && self.sex == 0
            && !(self.from_home || self.from_work || self.from_school)
    }
}

/// What [`Store::add_registration`] did with a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filed {
    /// Stored: the account had none.
    Stored,
    /// Not stored: the account already has one, and the first one stays.
    AlreadyOnFile,
    /// Not stored: longer than any client sends.
    Unreadable,
    /// Not stored: nothing in it was answered ([`RegistrationForm::is_blank`]).
    Blank,
}

/// The database.
pub struct Store {
    db: Connection,
    entropy: oss_net::opensec::Entropy,
}

/// The schema version this build writes (`PRAGMA user_version`).
///
/// - 0: the original tables, every password in the legacy format.
/// - 1: `users.pw_format` and `squads.pw_format` added.
/// - 2: the `registrations` table added, and the forms in
///   `users.demographics` moved into it.
const SCHEMA_VERSION: i64 = 2;

/// The `registrations` table (schema version 2).
// `IF NOT EXISTS`, so a second process migrating the same file at the same
// moment (`--show` during the biller's first start) finds the table made.
const REGISTRATIONS_TABLE: &str = "CREATE TABLE IF NOT EXISTS registrations (
        user_id INTEGER PRIMARY KEY,
        received INTEGER,
        real_name TEXT NOT NULL,
        email TEXT NOT NULL,
        city TEXT NOT NULL,
        state TEXT NOT NULL,
        sex INTEGER NOT NULL,
        age INTEGER NOT NULL,
        from_home INTEGER NOT NULL,
        from_work INTEGER NOT NULL,
        from_school INTEGER NOT NULL,
        processor INTEGER NOT NULL,
        win_owner TEXT NOT NULL,
        win_org TEXT NOT NULL,
        form BLOB NOT NULL
     )";

/// Writes `f`, read from `raw`, as `user_id`'s form unless one is on file.
/// True if it was written.
fn insert_registration(
    db: &Connection,
    user_id: u32,
    f: &RegistrationForm,
    raw: &[u8],
) -> Result<bool> {
    let n = db.execute(
        "INSERT INTO registrations (user_id, received, real_name, email, city, state,
            sex, age, from_home, from_work, from_school, processor, win_owner, win_org, form)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT (user_id) DO NOTHING",
        params![
            user_id,
            f.received,
            f.real_name,
            f.email,
            f.city,
            f.state,
            f.sex,
            f.age,
            f.from_home,
            f.from_work,
            f.from_school,
            f.processor,
            f.win_owner,
            f.win_org,
            raw
        ],
    )?;
    Ok(n == 1)
}

/// `pw_format` 0: `hash` is SHA-256 over `salt‖password`, then over
/// `digest‖salt` for 4095 more rounds (32 raw bytes). Verified, never written.
const FORMAT_LEGACY: i64 = 0;
/// `pw_format` 1: `hash` is an Argon2id PHC string; `salt` is empty, because
/// the salt is inside the string.
const FORMAT_ARGON2ID: i64 = 1;

// Argon2id parameters for new hashes: OWASP's Password Storage Cheat Sheet
// (read 2026-11-30) recommends Argon2id with "a minimum configuration of
// 19 MiB of memory, an iteration count of 2, and 1 degree of parallelism";
// this is that configuration. Each stored hash records its own parameters, so
// raising these only changes new hashes, and older ones are re-hashed with
// the new values at their next successful check.
/// Argon2id memory cost in KiB (19 MiB).
const ARGON2_M_KIB: u32 = 19 * 1024;
/// Argon2id iterations.
const ARGON2_T: u32 = 2;
/// Argon2id lanes.
const ARGON2_P: u32 = 1;

/// Rounds of the legacy format.
const LEGACY_ROUNDS: usize = 4096;

/// The legacy password hash, kept only to verify rows written before
/// Argon2id. New hashes never use it.
fn legacy_hash(salt: &[u8], password: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(password.as_bytes());
    let mut d = h.finalize();
    for _ in 1..LEGACY_ROUNDS {
        let mut h = Sha256::new();
        h.update(d);
        h.update(salt);
        d = h.finalize();
    }
    d.to_vec()
}

/// Compares in constant time (for the legacy format; Argon2id hashes are
/// compared in constant time by the `password-hash` crate).
fn eq_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hash_error(e: impl std::error::Error + Send + Sync + 'static) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

/// The Argon2id hasher with the current parameters.
fn argon2() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, None).map_err(hash_error)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// True if `h` was made with the current algorithm, version and parameters.
fn is_current(h: &PasswordHash) -> bool {
    h.algorithm.as_str() == argon2::ARGON2ID_IDENT.as_str()
        && h.version == Some(Version::V0x13.into())
        && Params::try_from(h).is_ok_and(|p| {
            p.m_cost() == ARGON2_M_KIB && p.t_cost() == ARGON2_T && p.p_cost() == ARGON2_P
        })
}

/// What checking a stored password found.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Not the password, or the stored value could not be read.
    Wrong,
    /// The password; `rehash` if it should be stored again in the current
    /// format and parameters.
    Right { rehash: bool },
}

/// Checks `password` against a stored `(pw_format, salt, hash)`.
fn verify(format: i64, salt: &[u8], stored: &[u8], password: &str) -> Verdict {
    match format {
        FORMAT_LEGACY => {
            if eq_ct(&legacy_hash(salt, password), stored) {
                Verdict::Right { rehash: true }
            } else {
                Verdict::Wrong
            }
        }
        FORMAT_ARGON2ID => {
            let parsed = std::str::from_utf8(stored)
                .ok()
                .and_then(|s| PasswordHash::new(s).ok());
            let Some(h) = parsed else {
                tracing::warn!(target: "biller", "a stored password hash could not be read");
                return Verdict::Wrong;
            };
            // Verified with the parameters stored in `h`, not the current ones.
            match argon2().map(|a| a.verify_password(password.as_bytes(), &h)) {
                Ok(Ok(())) => Verdict::Right {
                    rehash: !is_current(&h),
                },
                _ => Verdict::Wrong,
            }
        }
        other => {
            tracing::warn!(target: "biller", "unknown password format {other}");
            Verdict::Wrong
        }
    }
}

/// True if `table` has a column `column`.
fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    db.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

/// Brings a database up to [`SCHEMA_VERSION`], in one transaction. Safe to
/// run on every open: it does nothing to a database that is already current.
fn migrate(db: &Connection) -> Result<()> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            format!(
                "the database is schema version {version}, newer than this biller \
                 understands ({SCHEMA_VERSION}); use a newer biller"
            )
            .into(),
        ));
    }
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    if version < 1 {
        for table in ["users", "squads"] {
            if !has_column(&tx, table, "pw_format")? {
                // Every row already there is in the legacy format, so the
                // default marks them all correctly.
                tx.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN pw_format INTEGER NOT NULL DEFAULT {FORMAT_LEGACY}"
                ))?;
            }
        }
    }
    if version < 2 {
        tx.execute_batch(REGISTRATIONS_TABLE)?;
        // Forms an older biller kept whole in `users.demographics` move into
        // the table, and the column is emptied, so no form is held twice. One
        // that cannot be read (longer than any client sends), a blank one,
        // and any value that is not a blob (only a hand edit could make one)
        // stay where they are, and the account is asked for a form.
        let old: Vec<(u32, Vec<u8>)> = {
            let mut st = tx.prepare(
                "SELECT id, demographics FROM users WHERE typeof(demographics) = 'blob'",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_>>()?
        };
        for (id, raw) in old {
            if let Some(f) = RegistrationForm::parse(&raw).filter(|f| !f.is_blank()) {
                insert_registration(&tx, id, &f, &raw)?;
                tx.execute(
                    "UPDATE users SET demographics = NULL WHERE id = ?1",
                    params![id],
                )?;
            }
        }
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()
}

const USER_COLS: &str = "id, name, created, seconds, banner, squad, chats, banned";

fn user_row(r: &rusqlite::Row<'_>) -> Result<User> {
    Ok(User {
        id: r.get(0)?,
        name: r.get(1)?,
        created: r.get(2)?,
        seconds: r.get(3)?,
        banner: r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default(),
        squad: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        chats: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        banned: r.get::<_, i64>(7)? != 0,
    })
}

impl Store {
    /// Opens (creating if needed) a database file, and brings an older one up
    /// to date: a database from before Argon2id gains a `pw_format` column on
    /// `users` and `squads`, with every existing row marked as the legacy
    /// format; and a database from before the `registrations` table gains
    /// it, with every form kept in `users.demographics` moved into it. Each
    /// step is done once, all in one transaction; passwords are not touched
    /// until their accounts next log in.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(db)
    }

    /// A database in memory (for tests).
    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(db: Connection) -> Result<Self> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                salt BLOB NOT NULL,
                hash BLOB NOT NULL,
                created INTEGER NOT NULL,
                seconds INTEGER NOT NULL DEFAULT 0,
                banner BLOB,
                squad TEXT,
                chats TEXT,
                banned INTEGER NOT NULL DEFAULT 0,
                demographics BLOB
             );
             CREATE TABLE IF NOT EXISTS scores (
                user_id INTEGER NOT NULL,
                score_id INTEGER NOT NULL,
                kills INTEGER NOT NULL,
                deaths INTEGER NOT NULL,
                flags INTEGER NOT NULL,
                points INTEGER NOT NULL,
                flag_points INTEGER NOT NULL,
                PRIMARY KEY (user_id, score_id)
             );
             CREATE TABLE IF NOT EXISTS squads (
                name TEXT PRIMARY KEY COLLATE NOCASE,
                salt BLOB NOT NULL,
                hash BLOB NOT NULL,
                owner INTEGER NOT NULL,
                created INTEGER NOT NULL
             );",
        )?;
        // The tables above are the original (version 0) schema; a new
        // database is brought up to date by the same steps as an old one.
        migrate(&db)?;
        Ok(Self {
            db,
            entropy: oss_net::opensec::os_entropy(),
        })
    }

    fn salt(&self) -> [u8; 16] {
        let mut s = [0u8; 16];
        (self.entropy)(&mut s);
        s
    }

    /// A new Argon2id hash of `password`, as the bytes of its PHC string.
    fn new_hash(&self, password: &str) -> Result<Vec<u8>> {
        let h = argon2()?
            .hash_password_with_salt(password.as_bytes(), &self.salt())
            .map_err(hash_error)?;
        Ok(h.to_string().into_bytes())
    }

    /// Checks `password` against a row of `table` (`users` or `squads`)
    /// found by `key_col = key`, and re-hashes it in the current format if
    /// it matched an older one. A failed re-hash is logged and the check
    /// still succeeds: the old hash is left as it was.
    fn check_and_upgrade(
        &self,
        table: &str,
        key_col: &str,
        key: &dyn rusqlite::ToSql,
        password: &str,
    ) -> Result<bool> {
        let (format, salt, stored): (i64, Vec<u8>, Vec<u8>) = self.db.query_row(
            &format!("SELECT pw_format, salt, hash FROM {table} WHERE {key_col} = ?1"),
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        match verify(format, &salt, &stored, password) {
            Verdict::Wrong => Ok(false),
            Verdict::Right { rehash } => {
                if rehash {
                    // Only if the row still holds what was just verified, so
                    // a password changed in between is never overwritten.
                    let upgraded = self.new_hash(password).and_then(|new| {
                        self.db.execute(
                            &format!(
                                "UPDATE {table} SET salt = X'', hash = ?2, pw_format = ?3
                                 WHERE {key_col} = ?1 AND pw_format = ?4 AND hash = ?5"
                            ),
                            params![key, new, FORMAT_ARGON2ID, format, stored],
                        )
                    });
                    if let Err(e) = upgraded {
                        tracing::warn!(target: "biller", "re-hashing a {table} password failed: {e}");
                    }
                }
                Ok(true)
            }
        }
    }

    /// Looks an account up by name (case-insensitive).
    pub fn user(&self, name: &str) -> Result<Option<User>> {
        self.db
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE name = ?1"),
                params![name],
                user_row,
            )
            .optional()
    }

    /// Looks an account up by id.
    pub fn user_by_id(&self, id: u32) -> Result<Option<User>> {
        self.db
            .query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
                params![id],
                user_row,
            )
            .optional()
    }

    /// Creates an account.
    pub fn create_user(&self, name: &str, password: &str, now: i64) -> Result<User> {
        self.db.execute(
            "INSERT INTO users (name, salt, hash, pw_format, created)
             VALUES (?1, X'', ?2, ?3, ?4)",
            params![name, self.new_hash(password)?, FORMAT_ARGON2ID, now],
        )?;
        self.user(name)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    /// True if `password` is the account's password. A password stored in an
    /// older format, or with older Argon2id parameters, is re-hashed with the
    /// current ones when it matches.
    pub fn check_password(&self, id: u32, password: &str) -> Result<bool> {
        self.check_and_upgrade("users", "id", &id, password)
    }

    /// Changes a password.
    pub fn set_password(&self, id: u32, password: &str) -> Result<()> {
        self.db.execute(
            "UPDATE users SET salt = X'', hash = ?2, pw_format = ?3 WHERE id = ?1",
            params![id, self.new_hash(password)?, FORMAT_ARGON2ID],
        )?;
        Ok(())
    }

    /// Adds play time.
    pub fn add_seconds(&self, id: u32, secs: u32) -> Result<()> {
        self.db.execute(
            "UPDATE users SET seconds = seconds + ?2 WHERE id = ?1",
            params![id, secs],
        )?;
        Ok(())
    }

    /// Stores a banner.
    pub fn set_banner(&self, id: u32, banner: &[u8]) -> Result<()> {
        self.db.execute(
            "UPDATE users SET banner = ?2 WHERE id = ?1",
            params![id, banner],
        )?;
        Ok(())
    }

    /// Stores a `?chat=` list.
    pub fn set_chats(&self, id: u32, chats: &str) -> Result<()> {
        self.db.execute(
            "UPDATE users SET chats = ?2 WHERE id = ?1",
            params![id, chats],
        )?;
        Ok(())
    }

    /// Stores a registration form, as a zone passes it on (C2S `0x17` without
    /// its type byte), received at `now`. The first form an account sends is
    /// the one kept: a later one is not stored. A blank one
    /// ([`RegistrationForm::is_blank`]) is not stored either, so the account
    /// is asked again.
    pub fn add_registration(&self, id: u32, data: &[u8], now: i64) -> Result<Filed> {
        let Some(mut f) = RegistrationForm::parse(data) else {
            return Ok(Filed::Unreadable);
        };
        if f.is_blank() {
            return Ok(Filed::Blank);
        }
        f.received = Some(now);
        Ok(if insert_registration(&self.db, id, &f, data)? {
            Filed::Stored
        } else {
            Filed::AlreadyOnFile
        })
    }

    /// Whether an account has a registration form on file.
    pub fn has_registration(&self, id: u32) -> Result<bool> {
        self.db
            .query_row(
                "SELECT 1 FROM registrations WHERE user_id = ?1",
                params![id],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
    }

    /// An account's registration form, if it has one on file.
    pub fn registration(&self, id: u32) -> Result<Option<RegistrationForm>> {
        let row: Option<(Option<i64>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT received, form FROM registrations WHERE user_id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(received, raw)| {
            RegistrationForm::parse(&raw).map(|f| RegistrationForm { received, ..f })
        }))
    }

    /// Bans or unbans an account.
    pub fn set_banned(&self, name: &str, banned: bool) -> Result<bool> {
        Ok(self.db.execute(
            "UPDATE users SET banned = ?2 WHERE name = ?1",
            params![name, banned],
        )? > 0)
    }

    /// A user's score in a realm.
    pub fn score(&self, id: u32, score_id: u32) -> Result<Option<Score>> {
        self.db
            .query_row(
                "SELECT kills, deaths, flags, points, flag_points FROM scores
                 WHERE user_id = ?1 AND score_id = ?2",
                params![id, score_id],
                |r| {
                    Ok(Score {
                        kills: r.get(0)?,
                        deaths: r.get(1)?,
                        flags: r.get(2)?,
                        points: r.get(3)?,
                        flag_points: r.get(4)?,
                    })
                },
            )
            .optional()
    }

    /// Stores a user's score in a realm.
    pub fn set_score(&self, id: u32, score_id: u32, s: &Score) -> Result<()> {
        self.db.execute(
            "INSERT INTO scores (user_id, score_id, kills, deaths, flags, points, flag_points)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (user_id, score_id) DO UPDATE SET kills = ?3, deaths = ?4,
                flags = ?5, points = ?6, flag_points = ?7",
            params![
                id,
                score_id,
                s.kills,
                s.deaths,
                s.flags,
                s.points,
                s.flag_points
            ],
        )?;
        Ok(())
    }

    /// Clears every score in a realm.
    pub fn reset_scores(&self, score_id: u32) -> Result<()> {
        self.db
            .execute("DELETE FROM scores WHERE score_id = ?1", params![score_id])?;
        Ok(())
    }

    // ---- squads -------------------------------------------------------------

    /// Looks a squad up.
    pub fn squad(&self, name: &str) -> Result<Option<Squad>> {
        self.db
            .query_row(
                "SELECT name, owner FROM squads WHERE name = ?1",
                params![name],
                |r| {
                    Ok(Squad {
                        name: r.get(0)?,
                        owner: r.get(1)?,
                    })
                },
            )
            .optional()
    }

    /// Creates a squad owned by `owner`, who joins it.
    pub fn create_squad(&self, name: &str, password: &str, owner: u32, now: i64) -> Result<()> {
        self.db.execute(
            "INSERT INTO squads (name, salt, hash, pw_format, owner, created)
             VALUES (?1, X'', ?2, ?3, ?4, ?5)",
            params![name, self.new_hash(password)?, FORMAT_ARGON2ID, owner, now],
        )?;
        self.set_squad(owner, name)
    }

    /// True if `password` is the squad's password. Re-hashes an older format
    /// when it matches, as [`Store::check_password`] does.
    pub fn check_squad_password(&self, name: &str, password: &str) -> Result<bool> {
        self.check_and_upgrade("squads", "name", &name, password)
    }

    /// Changes a squad's password.
    pub fn set_squad_password(&self, name: &str, password: &str) -> Result<()> {
        self.db.execute(
            "UPDATE squads SET salt = X'', hash = ?2, pw_format = ?3 WHERE name = ?1",
            params![name, self.new_hash(password)?, FORMAT_ARGON2ID],
        )?;
        Ok(())
    }

    /// Gives a squad to another member.
    pub fn set_squad_owner(&self, name: &str, owner: u32) -> Result<()> {
        self.db.execute(
            "UPDATE squads SET owner = ?2 WHERE name = ?1",
            params![name, owner],
        )?;
        Ok(())
    }

    /// Sets (or with `""` clears) a user's squad.
    pub fn set_squad(&self, id: u32, squad: &str) -> Result<()> {
        self.db.execute(
            "UPDATE users SET squad = ?2 WHERE id = ?1",
            params![id, squad],
        )?;
        Ok(())
    }

    /// Names of a squad's members.
    pub fn squad_members(&self, name: &str) -> Result<Vec<String>> {
        let mut st = self
            .db
            .prepare("SELECT name FROM users WHERE squad = ?1 COLLATE NOCASE ORDER BY name")?;
        let rows = st.query_map(params![name], |r| r.get(0))?;
        rows.collect()
    }

    /// Deletes a squad; its members are left squadless.
    pub fn dissolve_squad(&self, name: &str) -> Result<()> {
        self.db.execute(
            "UPDATE users SET squad = '' WHERE squad = ?1 COLLATE NOCASE",
            params![name],
        )?;
        self.db
            .execute("DELETE FROM squads WHERE name = ?1", params![name])?;
        Ok(())
    }
}

/// Unix seconds as (year, month, day, hour, minute, second), UTC.
pub fn civil(t: i64) -> [u16; 6] {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Howard Hinnant's days-to-civil
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    [
        u16::try_from(y).unwrap_or(0),
        m as u16,
        d as u16,
        (secs / 3600) as u16,
        (secs % 3600 / 60) as u16,
        (secs % 60) as u16,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_and_squads() {
        let s = Store::in_memory().expect("db");
        let u = s.create_user("Alice", "pw", 1_060_012_551).expect("create");
        assert_eq!(s.user("alice").expect("q").map(|x| x.id), Some(u.id));
        assert!(s.check_password(u.id, "pw").expect("pw"));
        assert!(!s.check_password(u.id, "PW").expect("pw"));
        assert!(s.create_user("ALICE", "x", 0).is_err());
        s.create_squad("Hawks", "sq", u.id, 0).expect("squad");
        assert_eq!(
            s.user_by_id(u.id).expect("q").map(|x| x.squad),
            Some("Hawks".into())
        );
        assert!(s.check_squad_password("hawks", "sq").expect("pw"));
        assert_eq!(
            s.squad_members("HAWKS").expect("m"),
            vec!["Alice".to_owned()]
        );
        s.dissolve_squad("hawks").expect("dissolve");
        assert!(s.squad("hawks").expect("q").is_none());
        let sc = Score {
            kills: 1,
            points: 5,
            ..Score::default()
        };
        s.set_score(u.id, 3, &sc).expect("score");
        assert_eq!(s.score(u.id, 3).expect("q"), Some(sc));
        assert_eq!(s.score(u.id, 4).expect("q"), None);
    }

    // ---- password storage ---------------------------------------------------
    //
    // The legacy fixtures below are constants, not calls to `legacy_hash`, so
    // a mistake in the kept verifier cannot pass its own tests. They were made
    // with the code as it stood before Argon2id and checked against an
    // independent implementation of the same steps.

    /// The tables exactly as databases written before Argon2id hold them.
    const SCHEMA_V0: &str = "CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            salt BLOB NOT NULL,
            hash BLOB NOT NULL,
            created INTEGER NOT NULL,
            seconds INTEGER NOT NULL DEFAULT 0,
            banner BLOB,
            squad TEXT,
            chats TEXT,
            banned INTEGER NOT NULL DEFAULT 0,
            demographics BLOB
         );
         CREATE TABLE scores (
            user_id INTEGER NOT NULL,
            score_id INTEGER NOT NULL,
            kills INTEGER NOT NULL,
            deaths INTEGER NOT NULL,
            flags INTEGER NOT NULL,
            points INTEGER NOT NULL,
            flag_points INTEGER NOT NULL,
            PRIMARY KEY (user_id, score_id)
         );
         CREATE TABLE squads (
            name TEXT PRIMARY KEY COLLATE NOCASE,
            salt BLOB NOT NULL,
            hash BLOB NOT NULL,
            owner INTEGER NOT NULL,
            created INTEGER NOT NULL
         );";

    /// A legacy account row: salt `00 01 … 0f`, password `hunter2-legacy`.
    const LEGACY_USER_PW: &str = "hunter2-legacy";
    const LEGACY_USER_SALT: &str = "000102030405060708090a0b0c0d0e0f";
    const LEGACY_USER_HASH: &str =
        "5268c0ed96a6e8fbaa6dc93f69665978dfa80d9089ee9c09bb320c4ec5a9568c";
    /// A legacy squad row: salt `10 11 … 1f`, password `wings`.
    const LEGACY_SQUAD_PW: &str = "wings";
    const LEGACY_SQUAD_SALT: &str = "101112131415161718191a1b1c1d1e1f";
    const LEGACY_SQUAD_HASH: &str =
        "ea50934b859fd6313366ce69df9d3cf5da74b6b43d8e1142848377a7c4db52f3";

    const CURRENT_PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

    /// Inserts the legacy account (named `Oldtimer`) and squad (`Owls`) by
    /// raw SQL, into either schema.
    fn insert_legacy_rows(db: &Connection) {
        db.execute_batch(&format!(
            "INSERT INTO users (name, salt, hash, created)
               VALUES ('Oldtimer', X'{LEGACY_USER_SALT}', X'{LEGACY_USER_HASH}', 0);
             INSERT INTO squads (name, salt, hash, owner, created)
               VALUES ('Owls', X'{LEGACY_SQUAD_SALT}', X'{LEGACY_SQUAD_HASH}', 1, 0);"
        ))
        .expect("legacy rows");
    }

    /// `(pw_format, salt, hash)` of a row.
    fn raw(s: &Store, table: &str, key_col: &str, key: &str) -> (i64, Vec<u8>, Vec<u8>) {
        s.db.query_row(
            &format!("SELECT pw_format, salt, hash FROM {table} WHERE {key_col} = ?1"),
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row")
    }

    fn assert_current(row: &(i64, Vec<u8>, Vec<u8>)) {
        assert_eq!(row.0, FORMAT_ARGON2ID);
        assert!(row.1.is_empty(), "salt column should be empty");
        let phc = std::str::from_utf8(&row.2).expect("utf-8");
        assert!(phc.starts_with(CURRENT_PREFIX), "{phc}");
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn the_legacy_verifier_matches_the_pinned_values() {
        assert_eq!(
            legacy_hash(&unhex(LEGACY_USER_SALT), LEGACY_USER_PW),
            unhex(LEGACY_USER_HASH)
        );
        assert_eq!(
            legacy_hash(&unhex(LEGACY_SQUAD_SALT), LEGACY_SQUAD_PW),
            unhex(LEGACY_SQUAD_HASH)
        );
    }

    #[test]
    fn new_accounts_and_squads_get_argon2id() {
        let s = Store::in_memory().expect("db");
        let u = s.create_user("Newcomer", "fresh-pw", 0).expect("create");
        assert_current(&raw(&s, "users", "name", "Newcomer"));
        assert!(s.check_password(u.id, "fresh-pw").expect("pw"));
        assert!(!s.check_password(u.id, "fresh-PW").expect("pw"));
        s.create_squad("Larks", "sq-pw", u.id, 0).expect("squad");
        assert_current(&raw(&s, "squads", "name", "Larks"));
        assert!(s.check_squad_password("Larks", "sq-pw").expect("pw"));
        assert!(!s.check_squad_password("Larks", "sq-p").expect("pw"));
        // Two accounts with one password get different salts.
        s.create_user("Second", "fresh-pw", 0).expect("create");
        assert_ne!(
            raw(&s, "users", "name", "Newcomer").2,
            raw(&s, "users", "name", "Second").2
        );
        // Changing a password stores Argon2id too.
        s.set_password(u.id, "changed").expect("set");
        assert_current(&raw(&s, "users", "name", "Newcomer"));
        assert!(s.check_password(u.id, "changed").expect("pw"));
        assert!(!s.check_password(u.id, "fresh-pw").expect("pw"));
        s.set_squad_password("Larks", "sq-changed").expect("set");
        assert_current(&raw(&s, "squads", "name", "Larks"));
        assert!(s.check_squad_password("Larks", "sq-changed").expect("pw"));
    }

    #[test]
    fn a_legacy_account_verifies_and_is_upgraded_only_by_the_right_password() {
        let s = Store::in_memory().expect("db");
        insert_legacy_rows(&s.db);
        let id = s.user("oldtimer").expect("q").expect("user").id;
        let before = raw(&s, "users", "id", &id.to_string());
        assert_eq!(before.0, FORMAT_LEGACY);

        assert!(!s.check_password(id, "hunter2-LEGACY").expect("pw"));
        assert!(!s.check_password(id, "").expect("pw"));
        assert_eq!(raw(&s, "users", "id", &id.to_string()), before);

        assert!(s.check_password(id, LEGACY_USER_PW).expect("pw"));
        let after = raw(&s, "users", "id", &id.to_string());
        assert_current(&after);
        assert!(s.check_password(id, LEGACY_USER_PW).expect("pw"));
        assert!(!s.check_password(id, "hunter2-LEGACY").expect("pw"));
        // Verifying an up-to-date hash leaves it alone.
        assert_eq!(raw(&s, "users", "id", &id.to_string()), after);
    }

    #[test]
    fn a_legacy_squad_verifies_and_is_upgraded_only_by_the_right_password() {
        let s = Store::in_memory().expect("db");
        insert_legacy_rows(&s.db);
        let before = raw(&s, "squads", "name", "Owls");
        assert_eq!(before.0, FORMAT_LEGACY);

        assert!(!s.check_squad_password("Owls", "Wings").expect("pw"));
        assert_eq!(raw(&s, "squads", "name", "Owls"), before);

        assert!(s.check_squad_password("Owls", LEGACY_SQUAD_PW).expect("pw"));
        assert_current(&raw(&s, "squads", "name", "Owls"));
        assert!(s.check_squad_password("Owls", LEGACY_SQUAD_PW).expect("pw"));
        assert!(!s.check_squad_password("Owls", "Wings").expect("pw"));
    }

    #[test]
    fn a_hash_with_older_parameters_is_raised_on_login() {
        let s = Store::in_memory().expect("db");
        let u = s.create_user("Raiser", "pw", 0).expect("create");
        let weak = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, None).expect("params"),
        )
        .hash_password_with_salt(b"pw", &[7u8; 16])
        .expect("hash")
        .to_string();
        assert!(weak.starts_with("$argon2id$v=19$m=1024,t=1,p=1$"));
        s.db.execute(
            "UPDATE users SET hash = ?2 WHERE id = ?1",
            params![u.id, weak.as_bytes()],
        )
        .expect("weaken");
        assert!(!s.check_password(u.id, "PW").expect("pw"));
        assert_eq!(raw(&s, "users", "name", "Raiser").2, weak.as_bytes());
        assert!(s.check_password(u.id, "pw").expect("pw"));
        assert_current(&raw(&s, "users", "name", "Raiser"));
    }

    #[test]
    fn an_unreadable_hash_or_unknown_format_never_verifies() {
        let s = Store::in_memory().expect("db");
        let u = s.create_user("Broken", "pw", 0).expect("create");
        s.db.execute(
            "UPDATE users SET hash = X'00ff' WHERE id = ?1",
            params![u.id],
        )
        .expect("corrupt");
        assert!(!s.check_password(u.id, "pw").expect("pw"));
        s.db.execute(
            "UPDATE users SET pw_format = 99 WHERE id = ?1",
            params![u.id],
        )
        .expect("format");
        assert!(!s.check_password(u.id, "pw").expect("pw"));
    }

    /// A database file name in the temporary directory, removed (with its
    /// WAL files) when dropped.
    struct TempDb(std::path::PathBuf);

    impl TempDb {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            Self(std::env::temp_dir().join(format!(
                "oss-biller-{tag}-{}-{nanos}.db",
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

    #[test]
    fn a_database_file_from_before_argon2id_opens_and_migrates() {
        let file = TempDb::new("migrate");
        {
            let old = Connection::open(&file.0).expect("create old file");
            old.pragma_update(None, "journal_mode", "WAL").expect("wal");
            old.execute_batch(SCHEMA_V0).expect("old schema");
            insert_legacy_rows(&old);
            let v: i64 = old
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .expect("version");
            assert_eq!(v, 0);
        }

        let s = Store::open(&file.0).expect("open old file");
        let v: i64 =
            s.db.pragma_query_value(None, "user_version", |r| r.get(0))
                .expect("version");
        assert_eq!(v, SCHEMA_VERSION);
        assert!(has_column(&s.db, "users", "pw_format").expect("cols"));
        assert!(has_column(&s.db, "squads", "pw_format").expect("cols"));
        let user = s.user("Oldtimer").expect("q").expect("user");
        assert_eq!(raw(&s, "users", "name", "Oldtimer").0, FORMAT_LEGACY);
        assert_eq!(raw(&s, "squads", "name", "Owls").0, FORMAT_LEGACY);
        assert!(s.check_password(user.id, LEGACY_USER_PW).expect("pw"));
        assert_current(&raw(&s, "users", "name", "Oldtimer"));
        drop(s);

        // Opening it again changes nothing and everything still verifies.
        let s = Store::open(&file.0).expect("reopen");
        assert!(s.check_password(user.id, LEGACY_USER_PW).expect("pw"));
        assert!(!s.check_password(user.id, "nope").expect("pw"));
        assert_eq!(raw(&s, "squads", "name", "Owls").0, FORMAT_LEGACY);
        assert!(s.check_squad_password("Owls", LEGACY_SQUAD_PW).expect("pw"));
        assert_current(&raw(&s, "squads", "name", "Owls"));
        let n = s.create_user("Afterwards", "x", 0).expect("create");
        assert!(s.check_password(n.id, "x").expect("pw"));
    }

    #[test]
    fn a_database_from_a_newer_biller_is_refused() {
        let file = TempDb::new("newer");
        {
            let db = Connection::open(&file.0).expect("create");
            db.execute_batch(SCHEMA_V0).expect("schema");
            db.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .expect("version");
        }
        assert!(Store::open(&file.0).is_err());
    }

    // ---- registration forms -------------------------------------------------
    //
    // Every value below is invented.

    /// An invented form as a zone passes it on: C2S `0x17` without its type
    /// byte, 765 bytes.
    fn invented_form() -> Vec<u8> {
        use oss_proto::wire::FixedStr;
        let mut hardware = [FixedStr::<40>::default(); HARDWARE_STRINGS];
        hardware[0] = FixedStr::new(b"Invented Display Adapter");
        hardware[12] = FixedStr::new(b"Invented Sound Card");
        let r = Registration {
            real_name: FixedStr::new(b"Invented Person"),
            email: FixedStr::new(b"pilot@example.invalid"),
            city: FixedStr::new(b"Testtown"),
            state: FixedStr::new(b"Nowhereshire"),
            sex: b'M',
            age: 41,
            from_home: 1,
            from_work: 1,
            from_school: 0,
            processor: 586,
            unknown1: 0,
            unknown2: 0,
            win_owner: FixedStr::new(b"Invented Owner"),
            win_org: FixedStr::new(b"Invented Org"),
            hardware,
        };
        let mut out = Vec::new();
        r.encode(&mut out);
        assert_eq!(out.len(), Registration::LEN);
        out[1..].to_vec()
    }

    fn assert_invented(f: &RegistrationForm) {
        assert_eq!(f.real_name, "Invented Person");
        assert_eq!(f.email, "pilot@example.invalid");
        assert_eq!(f.city, "Testtown");
        assert_eq!(f.state, "Nowhereshire");
        assert_eq!((f.sex, f.age), (b'M', 41));
        assert_eq!(
            (f.from_home, f.from_work, f.from_school),
            (true, true, false)
        );
        assert_eq!(f.processor, 586);
        assert_eq!(
            (f.win_owner.as_str(), f.win_org.as_str()),
            ("Invented Owner", "Invented Org")
        );
        assert_eq!(f.hardware.len(), HARDWARE_STRINGS);
        assert_eq!(f.hardware[0], "Invented Display Adapter");
        assert_eq!(f.hardware[12], "Invented Sound Card");
        assert!(f.hardware[1..12].iter().all(String::is_empty));
    }

    #[test]
    fn a_form_is_stored_once_with_every_field() {
        let s = Store::in_memory().expect("db");
        let a = s.create_user("Former", "pw", 0).expect("create");
        let b = s.create_user("Other", "pw", 0).expect("create");
        assert!(!s.has_registration(a.id).expect("q"));
        assert_eq!(s.registration(a.id).expect("q"), None);

        let form = invented_form();
        assert_eq!(
            s.add_registration(a.id, &form, 1_700_000_000),
            Ok(Filed::Stored)
        );
        assert!(s.has_registration(a.id).expect("q"));
        assert!(!s.has_registration(b.id).expect("q"));
        let f = s.registration(a.id).expect("q").expect("on file");
        assert_eq!(f.received, Some(1_700_000_000));
        assert_invented(&f);

        // The first form stays: a later one is not stored.
        let mut other = vec![0u8; FORM_MAX];
        other[32..43].copy_from_slice(b"x@y.invalid");
        assert_eq!(
            s.add_registration(a.id, &other, 1_800_000_000),
            Ok(Filed::AlreadyOnFile)
        );
        assert_eq!(s.registration(a.id).expect("q"), Some(f));

        // The readable columns hold what the form says.
        let (email, processor): (String, u32) =
            s.db.query_row(
                "SELECT email, processor FROM registrations WHERE user_id = ?1",
                params![a.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("row");
        assert_eq!((email.as_str(), processor), ("pilot@example.invalid", 586));
    }

    #[test]
    fn a_short_form_is_read_as_padded_and_a_long_one_is_refused() {
        let s = Store::in_memory().expect("db");
        let u = s.create_user("Former", "pw", 0).expect("create");
        // Longer than any client sends: not stored, and nothing panics.
        assert_eq!(
            s.add_registration(u.id, &[b'a'; FORM_MAX + 1], 0),
            Ok(Filed::Unreadable)
        );
        assert!(!s.has_registration(u.id).expect("q"));
        // Only the real name and e-mail: the rest reads as not given.
        let form = invented_form();
        assert_eq!(s.add_registration(u.id, &form[..96], 0), Ok(Filed::Stored));
        let f = s.registration(u.id).expect("q").expect("on file");
        assert_eq!(
            (f.real_name.as_str(), f.email.as_str()),
            ("Invented Person", "pilot@example.invalid")
        );
        assert_eq!((f.city.as_str(), f.sex, f.processor), ("", 0, 0));
        assert_eq!(f.hardware.len(), HARDWARE_STRINGS);
        // A form with nothing answered is not kept, so the account is still
        // asked; machine details alone do not count as an answer. One answer
        // is enough.
        let v = s.create_user("Blank", "pw", 0).expect("create");
        assert_eq!(s.add_registration(v.id, &[], 0), Ok(Filed::Blank));
        let mut machine_only = vec![0u8; FORM_MAX];
        machine_only[157..161].copy_from_slice(&586u32.to_le_bytes());
        machine_only[165..170].copy_from_slice(b"Owner");
        assert_eq!(s.add_registration(v.id, &machine_only, 0), Ok(Filed::Blank));
        assert!(!s.has_registration(v.id).expect("q"));
        let mut age_only = vec![0u8; FORM_MAX];
        age_only[153] = 20;
        assert_eq!(s.add_registration(v.id, &age_only, 0), Ok(Filed::Stored));
        assert_eq!(s.registration(v.id).expect("q").map(|f| f.age), Some(20));
        // A field with no NUL ends at its own length.
        let mut full = vec![b'e'; FORM_MAX];
        full[..32].fill(b'n');
        assert_eq!(
            RegistrationForm::parse(&full).map(|f| (f.real_name.len(), f.email.len())),
            Some((32, 64))
        );
    }

    #[test]
    fn a_forms_debug_shows_none_of_it() {
        let f = RegistrationForm::parse(&invented_form()).expect("form");
        let shown = format!("{f:?} {f:#?}");
        for secret in ["Invented", "pilot", "example", "Testtown", "Nowhere", "586"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    /// Writes `form` into `users.demographics` for `name`, as a biller from
    /// before the `registrations` table stored it.
    fn old_style_form(db: &Connection, name: &str, form: &[u8]) {
        db.execute(
            "UPDATE users SET demographics = ?2 WHERE name = ?1",
            params![name, form],
        )
        .expect("old form");
    }

    fn demographics(s: &Store, name: &str) -> Option<Vec<u8>> {
        s.db.query_row(
            "SELECT demographics FROM users WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )
        .expect("row")
    }

    /// A version 0 and a version 1 file, each with a form kept the old way,
    /// open with the form moved into the table and the old column emptied.
    #[test]
    fn forms_kept_by_an_older_biller_move_into_the_table() {
        for from in [0, 1] {
            let file = TempDb::new(&format!("forms-v{from}"));
            {
                let old = Connection::open(&file.0).expect("create old file");
                old.execute_batch(SCHEMA_V0).expect("old schema");
                insert_legacy_rows(&old);
                if from == 1 {
                    old.execute_batch(
                        "ALTER TABLE users ADD COLUMN pw_format INTEGER NOT NULL DEFAULT 0;
                         ALTER TABLE squads ADD COLUMN pw_format INTEGER NOT NULL DEFAULT 0;
                         PRAGMA user_version = 1;",
                    )
                    .expect("v1");
                }
                old_style_form(&old, "Oldtimer", &invented_form());
                // One no client could send stays where it is.
                old.execute(
                    "INSERT INTO users (name, salt, hash, created, demographics)
                     VALUES ('Overlong', X'', X'', 0, ?1)",
                    params![vec![b'a'; FORM_MAX + 1]],
                )
                .expect("overlong");
                // Nor does a blank one, nor a value that is not a blob, which
                // must not stop the database opening.
                old.execute_batch(
                    "INSERT INTO users (name, salt, hash, created, demographics)
                     VALUES ('Emptyform', X'', X'', 0, X'');
                     INSERT INTO users (name, salt, hash, created, demographics)
                     VALUES ('Texty', X'', X'', 0, 'not a form');",
                )
                .expect("odd rows");
            }
            let s = Store::open(&file.0).expect("open old file");
            let v: i64 =
                s.db.pragma_query_value(None, "user_version", |r| r.get(0))
                    .expect("version");
            assert_eq!(v, SCHEMA_VERSION, "from v{from}");
            let id = s.user("Oldtimer").expect("q").expect("user").id;
            let f = s.registration(id).expect("q").expect("moved");
            assert_eq!(f.received, None, "from v{from}");
            assert_invented(&f);
            assert_eq!(demographics(&s, "Oldtimer"), None, "from v{from}");
            let long = s.user("Overlong").expect("q").expect("user").id;
            assert!(!s.has_registration(long).expect("q"));
            assert_eq!(
                demographics(&s, "Overlong").map(|d| d.len()),
                Some(FORM_MAX + 1)
            );
            for name in ["Emptyform", "Texty"] {
                let u = s.user(name).expect("q").expect("user").id;
                assert!(!s.has_registration(u).expect("q"), "{name} from v{from}");
            }
            // The passwords came through as well.
            assert!(s.check_password(id, LEGACY_USER_PW).expect("pw"));
            drop(s);
            // Opening it again changes nothing.
            let s = Store::open(&file.0).expect("reopen");
            assert_eq!(
                s.registration(id).expect("q").map(|f| f.email),
                Some("pilot@example.invalid".into())
            );
        }
    }

    #[test]
    fn dates() {
        assert_eq!(civil(1_060_012_551), [2003, 8, 4, 15, 55, 51]);
        assert_eq!(civil(0), [1970, 1, 1, 0, 0, 0]);
        assert_eq!(civil(951_782_400), [2000, 2, 29, 0, 0, 0]);
    }
}
