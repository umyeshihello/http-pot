mod config;
mod db;
mod pages;
mod tactics;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::Response,
    Router,
};
use rand::RngExt;
use serde_json::{Map, Value};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Semaphore;
use uuid::Uuid;

use config::Config;
use db::{clean, CredentialRow, Event, Logger, RequestRow};
use tactics::{Drip, Held, Permits};

#[derive(Default)]
struct IpState {
    hits: u64,
    login_attempts: u32,
    flagged: bool,
}

#[derive(Clone)]
struct App {
    cfg: Arc<Config>,
    logger: Logger,
    permits: Permits,
    ips: Arc<Mutex<HashMap<String, IpState>>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Portal {
    Sso,
    WordPress,
    PhpMyAdmin,
}

impl Portal {
    fn name(self) -> &'static str {
        match self {
            Portal::Sso => "sso",
            Portal::WordPress => "wordpress",
            Portal::PhpMyAdmin => "phpmyadmin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Bait {
    Env,
    GitConfig,
    GitHead,
    WpConfig,
    Aws,
    PhpInfo,
    SqlDump,
}

#[derive(Debug, PartialEq)]
enum Route {
    Login(Portal),
    PortalHome,
    Robots,
    Sitemap,
    Trap,
    Bait(Bait),
    Maze,
    Redirect,
    Api,
    Favicon,
    Unknown,
}

fn classify(path: &str) -> Route {
    let p = path.to_ascii_lowercase();
    let p = p.trim_end_matches('/');
    let p = if p.is_empty() { "/" } else { p };
    match p {
        "/" | "/login" | "/signin" | "/sign-in" | "/auth/login" | "/user/login" | "/account/login"
        | "/admin" | "/admin/login" | "/administrator" | "/portal" | "/sso" | "/owa"
        | "/owa/auth/logon.aspx" | "/remote/login" | "/vpn" | "/account/forgot-password"
        | "/account/unlock" => Route::Login(Portal::Sso),
        "/portal/home" | "/dashboard" | "/help" | "/privacy" => Route::PortalHome,
        "/robots.txt" => Route::Robots,
        "/sitemap.xml" => Route::Sitemap,
        "/favicon.ico" => Route::Favicon,
        _ if p == "/wp-login.php" || p.starts_with("/wp-admin") || p.ends_with("/wp-login.php") => {
            Route::Login(Portal::WordPress)
        }
        _ if p.contains("phpmyadmin") || p.starts_with("/pma") || p.starts_with("/myadmin") => {
            Route::Login(Portal::PhpMyAdmin)
        }
        _ if p.ends_with("/.env") || p.contains("/.env.") => Route::Bait(Bait::Env),
        _ if p.ends_with("/.git/config") => Route::Bait(Bait::GitConfig),
        _ if p.ends_with("/.git/head") => Route::Bait(Bait::GitHead),
        _ if p.contains("wp-config") => Route::Bait(Bait::WpConfig),
        _ if p.contains(".aws/credentials") || p.ends_with("/.aws/config") => Route::Bait(Bait::Aws),
        _ if p.ends_with("phpinfo.php") || p.ends_with("/info.php") || p.ends_with("/test.php") => {
            Route::Bait(Bait::PhpInfo)
        }
        _ if p.ends_with(".sql") || p.ends_with(".sql.gz") || p.ends_with("/backup.zip") || p.ends_with(".bak") => {
            Route::Bait(Bait::SqlDump)
        }
        _ if p.starts_with("/admin-backup")
            || p.starts_with("/internal")
            || p.starts_with("/api/v1/private")
            || p.starts_with("/old-site")
            || p.starts_with("/db-dumps")
            || p.starts_with("/staging") =>
        {
            Route::Trap
        }
        _ if p.starts_with("/m/") => Route::Maze,
        _ if p.starts_with("/r/") => Route::Redirect,
        _ if p.starts_with("/api") || p.ends_with(".json") || p.starts_with("/graphql") => Route::Api,
        _ => Route::Unknown,
    }
}

fn client_ip(cfg: &Config, headers: &HeaderMap, sock: SocketAddr) -> String {
    if cfg.trust_proxy_headers {
        for h in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
            if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok())
                && let Some(first) = v.split(',').next()
                    && let Ok(ip) = first.trim().parse::<IpAddr>() {
                        return ip.to_string();
                    }
        }
    }
    sock.ip().to_canonical().to_string()
}

fn headers_json(headers: &HeaderMap) -> Value {
    let mut m = Map::new();
    for (k, v) in headers {
        let v = clean(&String::from_utf8_lossy(v.as_bytes()), 4096);
        match m.get_mut(k.as_str()) {
            Some(Value::String(prev)) => {
                prev.push_str(", ");
                prev.push_str(&v);
            }
            _ => {
                m.insert(k.as_str().to_string(), Value::String(v));
            }
        }
    }
    Value::Object(m)
}

/// Parse a urlencoded or JSON login body into a flat map.
fn parse_form(headers: &HeaderMap, body: &[u8]) -> Map<String, Value> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if ct.contains("json")
        && let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) {
            return m;
        }
    form_urlencoded::parse(body)
        .map(|(k, v)| (clean(&k, 256), Value::String(clean(&v, 1024))))
        .collect()
}

fn pick(form: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        form.iter().find(|(fk, _)| fk.eq_ignore_ascii_case(k)).map(|(_, v)| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    })
}

const USER_KEYS: &[&str] = &[
    "username", "user", "login", "log", "email", "pma_username", "user_login", "uname", "userid",
    "account", "name",
];
const PASS_KEYS: &[&str] = &["password", "pass", "pwd", "passwd", "pma_password", "user_pass", "pw", "secret"];

fn html(status: StatusCode, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
        .body(body.into())
        .unwrap()
}

fn text(status: StatusCode, ct: &'static str, body: impl Into<Body>) -> Response {
    Response::builder().status(status).header(header::CONTENT_TYPE, ct).body(body.into()).unwrap()
}

fn redirect(to: &str) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, to)
        .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
        .body(Body::from(format!("<a href=\"{to}\">Found</a>")))
        .unwrap()
}

/// Make every response look like a slightly outdated LAMP box (bait for exploit kits).
fn dress(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::SERVER, HeaderValue::from_static("Apache/2.4.41 (Ubuntu)"));
    h.insert("x-powered-by", HeaderValue::from_static("PHP/7.4.3"));
    let sid = format!("PHPSESSID={:026x}; path=/; HttpOnly", rand::rng().random::<u128>() >> 24);
    if let Ok(v) = HeaderValue::from_str(&sid) {
        h.append(header::SET_COOKIE, v);
    }
    res
}

#[axum::debug_handler]
async fn handle(State(app): State<App>, ConnectInfo(sock): ConnectInfo<SocketAddr>, req: Request) -> Response {
    let id = Uuid::new_v4();
    let cfg = app.cfg.clone();
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(|q| clean(q, 4096));
    let headers = parts.headers;
    let ip = client_ip(&cfg, &headers, sock);
    let country = headers.get("cf-ipcountry").and_then(|v| v.to_str().ok()).map(str::to_string);
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| clean(s, 1024));
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(|s| clean(s, 255));
    let accepts_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));

    let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap_or_default();
    let route = classify(&path);
    let ip_log = ip.clone();

    // Bait and trap paths mark the source as a bot for the rest of its visit.
    let trips_wire = matches!(route, Route::Bait(_) | Route::Trap);
    let (flagged, login_attempts) = {
        let mut ips = app.ips.lock().unwrap();
        if ips.len() > 200_000 {
            ips.clear();
        }
        let st = ips.entry(ip.clone()).or_default();
        st.hits += 1;
        if trips_wire {
            st.flagged = true;
        }
        if matches!(route, Route::Login(_)) && method == Method::POST {
            st.login_attempts += 1;
        }
        (st.flagged, st.login_attempts)
    };

    // Log first: hung/slow responses may be abandoned (and the future dropped)
    // long before they finish. The tactic is filled in once it is decided.
    let body_str = (!body.is_empty()).then(|| clean(&String::from_utf8_lossy(&body), 16 * 1024));
    app.logger.send(Event::Request(RequestRow {
        id,
        ip: ip.clone(),
        country: country.clone(),
        method: method.to_string(),
        host,
        path: clean(&path, 2048),
        query,
        user_agent: user_agent.clone(),
        headers: headers_json(&headers),
        body: body_str,
        body_len: body.len() as i32,
        tactic: "pending".to_string(),
        flagged,
    }));

    // Credentials reference the request row, so they are queued after it.
    // Any POST that carries a password-ish field counts, whatever the path
    // (bots POST to /api/login, /xmlrpc.php, /user/auth, ...).
    let form = (method == Method::POST && !body.is_empty()).then(|| parse_form(&headers, &body));
    let password = form.as_ref().and_then(|f| pick(f, PASS_KEYS));
    if let (Some(form), Some(password)) = (form, password) {
        let portal = match route {
            Route::Login(p) => p.name(),
            Route::Api => "api",
            _ => "other",
        };
        let username = pick(&form, USER_KEYS);
        let password = Some(password);
        let canary_hit = [&username, &password].iter().any(|v| v.as_deref().is_some_and(pages::is_canary));
        if canary_hit {
            tracing::warn!(%ip, "honeytoken replayed on login form");
        }
        tracing::info!(%ip, portal, user = ?username, "credential captured");
        app.logger.send(Event::Credential(CredentialRow {
            request_id: id,
            ip,
            country,
            path: clean(&path, 2048),
            portal: portal.into(),
            username,
            password,
            form: Value::Object(form),
            user_agent,
            canary_hit,
        }));
    }

    let (tactic, res) = respond(&app, id, &route, &method, &path, flagged, login_attempts, accepts_gzip).await;
    app.logger.send(Event::Tactic { id, tactic });
    tracing::info!(ip = %ip_log, %method, path = %path, tactic, flagged, "request");
    dress(res)
}

#[allow(clippy::too_many_arguments)]
async fn respond(
    app: &App,
    id: Uuid,
    route: &Route,
    method: &Method,
    path: &str,
    flagged: bool,
    login_attempts: u32,
    accepts_gzip: bool,
) -> (&'static str, Response) {
    let cfg = &app.cfg;
    let max = Duration::from_secs(cfg.tarpit_max_secs);
    let is_login_post = matches!(route, Route::Login(_)) && *method == Method::POST;

    // 1. The tarpit roll: hold the connection open for a long time.
    //    Login POSTs are exempt from the silent hang so credentials are always logged promptly.
    let p = if flagged { cfg.flagged_tarpit_probability } else { cfg.tarpit_probability };
    let exempt = matches!(route, Route::Robots | Route::Favicon);
    if !exempt && rand::rng().random_bool(p)
        && let Ok(permit) = app.permits.clone().try_acquire_owned() {
            let held = Held::new(id, app.logger.clone(), permit);
            let roll: f64 = rand::rng().random();
            if roll < 0.2 && !is_login_post {
                // Silent hang: no status line at all, then a timeout. Capped under
                // Cloudflare's 100 s origin timeout so it isn't cut off as a 524.
                app.logger.send(Event::Tactic { id, tactic: "tarpit_hang" });
                let secs = rand::rng().random_range(60..95).min(cfg.tarpit_max_secs.max(1));
                tokio::time::sleep(Duration::from_secs(secs)).await;
                drop(held);
                return ("tarpit_hang", html(StatusCode::GATEWAY_TIMEOUT, "<h1>504 Gateway Timeout</h1>"));
            }
            let kind = match route {
                Route::Api => Drip::Json,
                Route::Trap | Route::Bait(_) => Drip::Listing,
                _ => Drip::Html,
            };
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, kind.content_type())
                .header(header::CACHE_CONTROL, "no-store")
                .header("x-accel-buffering", "no")
                .body(tactics::drip_body(kind, max, held))
                .unwrap();
            return (kind.name(), res);
        }

    // 2. Normal (but still annoying) handling, with human-ish latency.
    let jitter = rand::rng().random_range(0..=cfg.jitter_max_ms);
    tokio::time::sleep(Duration::from_millis(jitter)).await;

    match route {
        Route::Login(portal) => {
            if *method != Method::POST {
                let page = match portal {
                    Portal::Sso => pages::sso_login(&cfg.company_name, &cfg.company_domain, None, &csrf(), ""),
                    Portal::WordPress => pages::wp_login(false),
                    Portal::PhpMyAdmin => pages::pma_login(false),
                };
                return ("login_page", html(StatusCode::OK, page));
            }
            // Real auth backends take a moment to say no.
            let ms = rand::rng().random_range(600..2500);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            // Occasionally "succeed" so the bot thinks it found working creds and digs in.
            if rand::rng().random_bool(0.08) {
                let to = match portal {
                    Portal::WordPress => "/wp-admin/index.php",
                    _ => "/portal/home",
                };
                return ("login_fake_success", redirect(to));
            }
            if login_attempts > 6 && *portal == Portal::Sso && rand::rng().random_bool(0.5) {
                return ("login_locked", html(StatusCode::TOO_MANY_REQUESTS, pages::locked_page(&cfg.company_name)));
            }
            let page = match portal {
                Portal::Sso => pages::sso_login(
                    &cfg.company_name,
                    &cfg.company_domain,
                    Some("Incorrect username or password. Please try again."),
                    &csrf(),
                    "",
                ),
                Portal::WordPress => pages::wp_login(true),
                Portal::PhpMyAdmin => pages::pma_login(true),
            };
            ("login_failed", html(StatusCode::OK, page))
        }
        Route::PortalHome => slow_or_fast(app, id, tactics::maze_page(path), "portal_maze"),
        Route::Robots => ("robots", text(StatusCode::OK, "text/plain", pages::robots_txt())),
        Route::Sitemap => {
            let mut rng = tactics::fresh_rng();
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
            );
            for _ in 0..200 {
                xml.push_str(&format!("<url><loc>/m/{:016x}</loc></url>\n", rng.random::<u64>()));
            }
            xml.push_str("</urlset>\n");
            ("sitemap", text(StatusCode::OK, "application/xml", xml))
        }
        Route::Favicon => ("favicon", html(StatusCode::NOT_FOUND, pages::apache_404(path))),
        Route::Bait(kind) => {
            if cfg.bomb_enabled && accepts_gzip && rand::rng().random_bool(cfg.bomb_probability)
                && let Some(b) = tactics::bomb() {
                    let ct = if *kind == Bait::PhpInfo { "text/html" } else { "text/plain" };
                    let res = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, ct)
                        .header(header::CONTENT_ENCODING, "gzip")
                        .header(header::CACHE_CONTROL, "no-transform, no-store")
                        .body(Body::from(b))
                        .unwrap();
                    return ("gzip_bomb", res);
                }
            let d = &cfg.company_domain;
            match kind {
                Bait::Env => ("bait_env", text(StatusCode::OK, "text/plain", pages::fake_env(d))),
                Bait::GitConfig => ("bait_git_config", text(StatusCode::OK, "text/plain", pages::fake_git_config(d))),
                Bait::GitHead => ("bait_git_head", text(StatusCode::OK, "text/plain", "ref: refs/heads/main\n")),
                Bait::WpConfig => ("bait_wp_config", text(StatusCode::OK, "text/plain", pages::fake_wp_config())),
                Bait::Aws => ("bait_aws", text(StatusCode::OK, "text/plain", pages::fake_aws_credentials())),
                Bait::PhpInfo => ("bait_phpinfo", html(StatusCode::OK, pages::fake_phpinfo())),
                Bait::SqlDump => slow_or_fast(app, id, fake_sql_dump(), "bait_sql_slow"),
            }
        }
        Route::Trap | Route::Maze => slow_or_fast(app, id, tactics::maze_page(path), "maze"),
        Route::Redirect => {
            // Redirect chains: each hop costs the client a round trip and a little patience.
            if rand::rng().random_bool(0.85) {
                let ms: u64 = rand::rng().random_range(500..3000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                ("redirect_loop", redirect(&format!("/r/{:012x}", rand::rng().random::<u64>() >> 16)))
            } else {
                ("maze", html(StatusCode::OK, tactics::maze_page(path)))
            }
        }
        Route::Api => {
            let body = format!(
                "{{\"error\":\"unauthorized\",\"message\":\"Missing or invalid bearer token\",\"request_id\":\"{id}\",\
                 \"docs\":\"/api/v1/private/docs\"}}"
            );
            ("api_401", text(StatusCode::UNAUTHORIZED, "application/json", body))
        }
        Route::Unknown => {
            let roll: f64 = rand::rng().random();
            if roll < 0.45 {
                ("not_found", html(StatusCode::NOT_FOUND, pages::apache_404(path)))
            } else if roll < 0.65 {
                ("redirect_loop", redirect(&format!("/r/{:012x}", rand::rng().random::<u64>() >> 16)))
            } else if roll < 0.85 {
                slow_or_fast(app, id, tactics::maze_page(path), "maze")
            } else {
                // Pretend everything exists: vuln scanners report piles of false positives.
                ("fake_200", html(StatusCode::OK, tactics::maze_page(path)))
            }
        }
    }
}

/// Serve content slowly (5–30 s) if we have tarpit capacity, otherwise immediately.
fn slow_or_fast(app: &App, id: Uuid, content: String, tactic: &'static str) -> (&'static str, Response) {
    match app.permits.clone().try_acquire_owned() {
        Ok(permit) => {
            let held = Held::new(id, app.logger.clone(), permit);
            let total = Duration::from_secs(rand::rng().random_range(5..30));
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
                .body(tactics::slow_body(content, total, held))
                .unwrap();
            (tactic, res)
        }
        Err(_) => (tactic, html(StatusCode::OK, content)),
    }
}

fn csrf() -> String {
    format!("{:032x}", rand::rng().random::<u128>())
}

fn fake_sql_dump() -> String {
    let mut s = String::from(
        "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: db-prod-01    Database: portal_prod\n\
         -- ------------------------------------------------------\n\nDROP TABLE IF EXISTS `users`;\n\
         CREATE TABLE `users` (\n  `id` int NOT NULL AUTO_INCREMENT,\n  `email` varchar(255) NOT NULL,\n  \
         `password_hash` varchar(255) NOT NULL,\n  `role` varchar(32) NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB;\n\n\
         LOCK TABLES `users` WRITE;\nINSERT INTO `users` VALUES ",
    );
    let mut rng = tactics::fresh_rng();
    for i in 1..=200 {
        s.push_str(&format!(
            "({i},'user{i}@example.com','$2y$10${:053x}','{}'){}",
            rng.random::<u128>(),
            if i == 1 { "admin" } else { "user" },
            if i == 200 { ";\n" } else { "," }
        ));
    }
    s.push_str("UNLOCK TABLES;\n");
    s
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "http_pot=info".into()),
        )
        .init();

    let cfg = Config::from_env()?;
    tracing::info!(
        tarpit_p = cfg.tarpit_probability,
        flagged_p = cfg.flagged_tarpit_probability,
        bomb = cfg.bomb_enabled,
        "starting http-pot"
    );

    // Postgres may still be starting; retry for a while.
    let pool = {
        let mut tries = 0;
        loop {
            match PgPoolOptions::new().max_connections(8).connect(&cfg.database_url).await {
                Ok(p) => break p,
                Err(e) if tries < 30 => {
                    tries += 1;
                    tracing::warn!(error = %e, "database not ready, retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
    };
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    if cfg.bomb_enabled {
        let mib = cfg.bomb_size_mib;
        tokio::task::spawn_blocking(move || tactics::build_bomb(mib));
    }

    let app = App {
        logger: Logger::spawn(pool),
        permits: Arc::new(Semaphore::new(cfg.tarpit_max_concurrent)),
        ips: Arc::new(Mutex::new(HashMap::new())),
        cfg: Arc::new(cfg),
    };

    let router = Router::new().fallback(handle).with_state(app.clone());
    let listener = tokio::net::TcpListener::bind(&app.cfg.bind_addr).await?;
    tracing::info!(addr = %app.cfg.bind_addr, "listening");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(classify("/"), Route::Login(Portal::Sso));
        assert_eq!(classify("/wp-login.php"), Route::Login(Portal::WordPress));
        assert_eq!(classify("/phpMyAdmin/index.php"), Route::Login(Portal::PhpMyAdmin));
        assert_eq!(classify("/.env"), Route::Bait(Bait::Env));
        assert_eq!(classify("/laravel/.env"), Route::Bait(Bait::Env));
        assert_eq!(classify("/.git/config"), Route::Bait(Bait::GitConfig));
        assert_eq!(classify("/internal/docs"), Route::Trap);
        assert_eq!(classify("/m/abc"), Route::Maze);
        assert_eq!(classify("/api/users"), Route::Api);
        assert_eq!(classify("/cgi-bin/luci"), Route::Unknown);
    }

    #[test]
    fn form_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-www-form-urlencoded"));
        let f = parse_form(&h, b"log=admin&pwd=hunter2&wp-submit=Log+In");
        assert_eq!(pick(&f, USER_KEYS).as_deref(), Some("admin"));
        assert_eq!(pick(&f, PASS_KEYS).as_deref(), Some("hunter2"));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let f = parse_form(&h, br#"{"email":"a@b.c","password":"x"}"#);
        assert_eq!(pick(&f, USER_KEYS).as_deref(), Some("a@b.c"));
    }

    #[test]
    fn maze_is_deterministic() {
        assert_eq!(tactics::maze_page("/m/1"), tactics::maze_page("/m/1"));
        assert_ne!(tactics::maze_page("/m/1"), tactics::maze_page("/m/2"));
    }
}
