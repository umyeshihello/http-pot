//! Bot-disruption tactics. Everything that holds a connection open owns a
//! `Held` guard: it carries a semaphore permit (so the number of held sockets
//! is capped) and, when the client finally gives up and the body is dropped,
//! records how long we kept it busy and how many bytes we dribbled out.

use std::{
    convert::Infallible,
    hash::{DefaultHasher, Hash, Hasher},
    io::Write,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use axum::body::Body;
use bytes::Bytes;
use rand::{rngs::StdRng, RngExt, SeedableRng};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

use crate::db::{Event, Logger};

pub struct Held {
    id: Uuid,
    start: Instant,
    pub bytes: u64,
    logger: Logger,
    _permit: OwnedSemaphorePermit,
}

impl Held {
    pub fn new(id: Uuid, logger: Logger, permit: OwnedSemaphorePermit) -> Self {
        Self { id, start: Instant::now(), bytes: 0, logger, _permit: permit }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let secs = self.start.elapsed().as_secs_f64();
        tracing::debug!(id = %self.id, secs, bytes = self.bytes, "held connection released");
        self.logger.send(Event::HeldEnd { id: self.id, secs, bytes: self.bytes });
    }
}

pub fn seed_of(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

pub fn fresh_rng() -> StdRng {
    StdRng::from_rng(&mut rand::rng())
}

// ---------------------------------------------------------------- babble --

const WORDS: &[&str] = &[
    "quarterly", "invoice", "shipment", "manifest", "freight", "customs", "warehouse", "pallet",
    "routing", "carrier", "dispatch", "inventory", "audit", "compliance", "ledger", "account",
    "region", "terminal", "logistics", "partner", "contract", "renewal", "forecast", "capacity",
    "dock", "inbound", "outbound", "settlement", "transfer", "vendor", "portal", "credential",
    "backup", "archive", "internal", "confidential", "payroll", "budget", "review", "export",
    "database", "server", "cluster", "migration", "legacy", "report", "summary", "pending",
    "approved", "escalation", "ticket", "operations", "security", "policy", "access", "token",
];

fn sentence(rng: &mut StdRng) -> String {
    let n = rng.random_range(6..16);
    let mut s: Vec<&str> = (0..n).map(|_| WORDS[rng.random_range(0..WORDS.len())]).collect();
    let mut first = s[0].to_string();
    if let Some(c) = first.get_mut(0..1) {
        c.make_ascii_uppercase();
    }
    s[0] = &first;
    format!("{}.", s.join(" "))
}

fn maze_link(rng: &mut StdRng) -> String {
    let w = WORDS[rng.random_range(0..WORDS.len())];
    format!(r#"<a href="/m/{:016x}">{} {}</a>"#, rng.random::<u64>(), w, rng.random_range(2019..2027))
}

// ------------------------------------------------------------------ maze --

/// Deterministic, infinitely linked page: same URL -> same content, every page
/// links to ~30 more pages. Crawlers that ignore robots.txt wander forever.
pub fn maze_page(path: &str) -> String {
    let mut rng = StdRng::seed_from_u64(seed_of(path));
    let title = format!(
        "{} {} {}",
        WORDS[rng.random_range(0..WORDS.len())],
        WORDS[rng.random_range(0..WORDS.len())],
        rng.random_range(1000..9999)
    );
    let mut html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title} - Internal Wiki</title></head>\
         <body><h1>{title}</h1><p><a href=\"/internal/\">Internal</a> &raquo; Documents</p>"
    );
    for _ in 0..rng.random_range(4..9) {
        html.push_str("<p>");
        for _ in 0..rng.random_range(3..7) {
            html.push_str(&sentence(&mut rng));
            html.push(' ');
        }
        html.push_str("</p>");
    }
    html.push_str("<h3>Related documents</h3><ul>");
    for _ in 0..rng.random_range(20..40) {
        html.push_str(&format!("<li>{}</li>", maze_link(&mut rng)));
    }
    html.push_str("</ul></body></html>");
    html
}

/// Serve a finite body painfully slowly: chops `content` into small pieces
/// spread out over roughly `total` time.
pub fn slow_body(content: String, total: Duration, mut held: Held) -> Body {
    let stream = async_stream::stream! {
        let mut rng = fresh_rng();
        let bytes = content.into_bytes();
        let chunks = (bytes.len() / 64).clamp(1, 400);
        let per = (bytes.len() / chunks).max(1);
        let pause = total / chunks as u32;
        for piece in bytes.chunks(per) {
            let jitter = rng.random_range(0.5..1.5);
            tokio::time::sleep(pause.mul_f64(jitter)).await;
            held.bytes += piece.len() as u64;
            yield Ok::<Bytes, Infallible>(Bytes::copy_from_slice(piece));
        }
        drop(held);
    };
    Body::from_stream(stream)
}

// -------------------------------------------------------------- tarpits --

#[derive(Clone, Copy, Debug)]
pub enum Drip {
    /// Endless HTML document: babble paragraphs + maze links, a few bytes at a time.
    Html,
    /// Endless JSON array of fake user records (for API scanners).
    Json,
    /// Endless Apache "Index of /backup" listing of juicy-looking files.
    Listing,
}

impl Drip {
    pub fn name(self) -> &'static str {
        match self {
            Drip::Html => "tarpit_drip_html",
            Drip::Json => "tarpit_drip_json",
            Drip::Listing => "tarpit_drip_listing",
        }
    }
    pub fn content_type(self) -> &'static str {
        match self {
            Drip::Json => "application/json",
            _ => "text/html; charset=UTF-8",
        }
    }
}

/// Never-ending response. Sends a tiny chunk every 1–10 s (well under the
/// usual 30–120 s idle timeouts) so the client keeps waiting for the rest.
pub fn drip_body(kind: Drip, max: Duration, mut held: Held) -> Body {
    let stream = async_stream::stream! {
        let mut rng = fresh_rng();
        let deadline = Instant::now() + max;
        let prelude: String = match kind {
            Drip::Html => "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Loading…</title></head><body>".into(),
            Drip::Json => "{\"status\":\"ok\",\"page\":1,\"total\":184467,\"data\":[".into(),
            Drip::Listing => "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\"><html><head><title>Index of /backup</title></head>\
                              <body><h1>Index of /backup</h1><table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr>".into(),
        };
        held.bytes += prelude.len() as u64;
        yield Ok::<Bytes, Infallible>(Bytes::from(prelude));
        let mut i: u64 = 0;
        while Instant::now() < deadline {
            let wait = Duration::from_millis(rng.random_range(1_000..10_000));
            tokio::time::sleep(wait).await;
            let chunk = match kind {
                Drip::Html => {
                    if rng.random_bool(0.3) {
                        format!("<p>{}</p>", maze_link(&mut rng))
                    } else {
                        format!("<p>{}</p>", sentence(&mut rng))
                    }
                }
                Drip::Json => {
                    i += 1;
                    format!(
                        "{}{{\"id\":{},\"email\":\"{}.{}@example.com\",\"role\":\"{}\",\"api_key\":\"{:032x}\"}}",
                        if i == 1 { "" } else { "," },
                        10_000 + i,
                        WORDS[rng.random_range(0..WORDS.len())],
                        rng.random_range(10..99),
                        if rng.random_bool(0.1) { "admin" } else { "user" },
                        rng.random::<u128>(),
                    )
                }
                Drip::Listing => format!(
                    "<tr><td><a href=\"/m/{:016x}\">{}_{}_{}.sql.gz</a></td><td>2026-{:02}-{:02} 03:{:02}</td><td>{}M</td></tr>",
                    rng.random::<u64>(),
                    WORDS[rng.random_range(0..WORDS.len())],
                    WORDS[rng.random_range(0..WORDS.len())],
                    rng.random_range(1000..9999),
                    rng.random_range(1..13),
                    rng.random_range(1..29),
                    rng.random_range(0..60),
                    rng.random_range(12..4096),
                ),
            };
            // Sometimes dribble it out one byte per second for extra misery.
            if rng.random_bool(0.15) {
                for b in chunk.bytes().take(40) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    held.bytes += 1;
                    yield Ok(Bytes::copy_from_slice(&[b]));
                }
            } else {
                held.bytes += chunk.len() as u64;
                yield Ok(Bytes::from(chunk));
            }
        }
        drop(held);
    };
    Body::from_stream(stream)
}

// ------------------------------------------------------------ gzip bomb --

static BOMB: OnceLock<Bytes> = OnceLock::new();

pub fn bomb() -> Option<Bytes> {
    BOMB.get().cloned()
}

/// Pre-compress `mib` MiB of HTML-prefixed zeros once at startup (~1000:1).
/// Clients that honour Content-Encoding inflate it into memory or disk.
pub fn build_bomb(mib: u64) {
    let started = Instant::now();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = enc.write_all(b"<!DOCTYPE html><html><head><title>Backup</title></head><body><pre>");
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..mib {
        if enc.write_all(&zeros).is_err() {
            return;
        }
    }
    match enc.finish() {
        Ok(buf) => {
            tracing::info!(
                uncompressed_mib = mib,
                compressed_bytes = buf.len(),
                secs = started.elapsed().as_secs_f64(),
                "gzip bomb ready"
            );
            let _ = BOMB.set(Bytes::from(buf));
        }
        Err(e) => tracing::error!(error = %e, "failed to build gzip bomb"),
    }
}

pub type Permits = Arc<tokio::sync::Semaphore>;
