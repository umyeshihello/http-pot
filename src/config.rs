use std::{env, str::FromStr};

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    /// Trust CF-Connecting-IP / X-Forwarded-For / X-Real-IP for the client address.
    pub trust_proxy_headers: bool,
    /// Chance that any request gets its connection held open.
    pub tarpit_probability: f64,
    /// Same, for IPs that already tripped a trap (robots.txt trap path, bait file, ...).
    pub flagged_tarpit_probability: f64,
    /// Hard ceiling on how long we hold a single connection.
    pub tarpit_max_secs: u64,
    /// Max simultaneously held connections (so the pot can't DoS itself).
    pub tarpit_max_concurrent: usize,
    pub bomb_enabled: bool,
    /// Uncompressed size of the gzip bomb in MiB.
    pub bomb_size_mib: u64,
    /// Chance that a bait path (/.env, /.git/config, ...) gets the bomb instead of fake content.
    pub bomb_probability: f64,
    /// Random latency added to every non-tarpit response.
    pub jitter_max_ms: u64,
    /// Branding of the fake SSO portal.
    pub company_name: String,
    pub company_domain: String,
}

fn get<T: FromStr>(key: &str, default: T) -> T {
    env::var(key).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            bind_addr: get("BIND_ADDR", "0.0.0.0:8080".to_string()),
            database_url: env::var("DATABASE_URL")
                .map_err(|_| anyhow::anyhow!("DATABASE_URL must be set"))?,
            trust_proxy_headers: get("TRUST_PROXY_HEADERS", true),
            tarpit_probability: get("TARPIT_PROBABILITY", 0.25f64).clamp(0.0, 1.0),
            flagged_tarpit_probability: get("FLAGGED_TARPIT_PROBABILITY", 0.6f64).clamp(0.0, 1.0),
            tarpit_max_secs: get("TARPIT_MAX_SECS", 900),
            tarpit_max_concurrent: get("TARPIT_MAX_CONCURRENT", 4096),
            bomb_enabled: get("BOMB_ENABLED", true),
            bomb_size_mib: get("BOMB_SIZE_MIB", 10 * 1024),
            bomb_probability: get("BOMB_PROBABILITY", 0.3f64).clamp(0.0, 1.0),
            jitter_max_ms: get("JITTER_MAX_MS", 1500),
            company_name: get("COMPANY_NAME", "Northwind Logistics".to_string()),
            company_domain: get("COMPANY_DOMAIN", "northwind-logistics.com".to_string()),
        })
    }
}
