//! Non-blocking logging: handlers push events into a bounded channel and a
//! single writer task drains it into Postgres. If the DB is slow or down the
//! pot keeps serving (events are dropped, never awaited by the handler).

use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug)]
pub enum Event {
    Request(RequestRow),
    Credential(CredentialRow),
    Tactic { id: Uuid, tactic: &'static str },
    HeldEnd { id: Uuid, secs: f64, bytes: u64 },
}

#[derive(Debug)]
pub struct RequestRow {
    pub id: Uuid,
    pub ip: String,
    pub country: Option<String>,
    pub method: String,
    pub host: Option<String>,
    pub path: String,
    pub query: Option<String>,
    pub user_agent: Option<String>,
    pub headers: Value,
    pub body: Option<String>,
    pub body_len: i32,
    pub tactic: String,
    pub flagged: bool,
}

#[derive(Debug)]
pub struct CredentialRow {
    pub request_id: Uuid,
    pub ip: String,
    pub country: Option<String>,
    pub path: String,
    pub portal: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub form: Value,
    pub user_agent: Option<String>,
    pub canary_hit: bool,
}

#[derive(Clone)]
pub struct Logger {
    tx: mpsc::Sender<Event>,
}

impl Logger {
    pub fn spawn(pool: PgPool) -> Self {
        let (tx, rx) = mpsc::channel(50_000);
        tokio::spawn(writer(pool, rx));
        Self { tx }
    }

    pub fn send(&self, ev: Event) {
        if self.tx.try_send(ev).is_err() {
            tracing::warn!("log channel full or closed; dropping event");
        }
    }
}

/// Strip NUL bytes (Postgres text can't hold them) and cap length.
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| *c != '\0').take(max).collect();
    if s.chars().count() > max {
        out.push_str("…[truncated]");
    }
    out
}

async fn writer(pool: PgPool, mut rx: mpsc::Receiver<Event>) {
    while let Some(ev) = rx.recv().await {
        let res = match ev {
            Event::Request(r) => {
                sqlx::query(
                    "INSERT INTO requests (id, ip, country, method, host, path, query, user_agent, \
                     headers, body, body_len, tactic, flagged) \
                     VALUES ($1, $2::text::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                )
                .bind(r.id)
                .bind(&r.ip)
                .bind(&r.country)
                .bind(&r.method)
                .bind(&r.host)
                .bind(&r.path)
                .bind(&r.query)
                .bind(&r.user_agent)
                .bind(&r.headers)
                .bind(&r.body)
                .bind(r.body_len)
                .bind(&r.tactic)
                .bind(r.flagged)
                .execute(&pool)
                .await
            }
            Event::Credential(c) => {
                sqlx::query(
                    "INSERT INTO credentials (request_id, ip, country, path, portal, username, \
                     password, form, user_agent, canary_hit) \
                     VALUES ($1, $2::text::inet, $3, $4, $5, $6, $7, $8, $9, $10)",
                )
                .bind(c.request_id)
                .bind(&c.ip)
                .bind(&c.country)
                .bind(&c.path)
                .bind(&c.portal)
                .bind(&c.username)
                .bind(&c.password)
                .bind(&c.form)
                .bind(&c.user_agent)
                .bind(c.canary_hit)
                .execute(&pool)
                .await
            }
            Event::Tactic { id, tactic } => {
                sqlx::query("UPDATE requests SET tactic = $2 WHERE id = $1")
                    .bind(id)
                    .bind(tactic)
                    .execute(&pool)
                    .await
            }
            Event::HeldEnd { id, secs, bytes } => {
                sqlx::query("UPDATE requests SET held_secs = $2, held_bytes = $3 WHERE id = $1")
                    .bind(id)
                    .bind(secs)
                    .bind(bytes as i64)
                    .execute(&pool)
                    .await
            }
        };
        if let Err(e) = res {
            tracing::error!(error = %e, "db write failed");
        }
    }
}
