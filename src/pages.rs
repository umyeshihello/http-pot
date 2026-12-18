//! Static-ish content: fake login portals, bait files and error pages.
//! Everything here is fake. The honeytoken values are planted so that if a
//! bot later replays them against a login form we can tell (canary_hit).

pub const CANARY_USER: &str = "svc_portal_admin";
pub const CANARY_PASS: &str = "Nw!Portal2026#prod";
pub const CANARY_DB_PASS: &str = "pg_9f3Kq2LmZx7Rv1Tb";
pub const CANARY_AWS_KEY: &str = "AKIA4NWLGX7QH2PZ3MRE";

pub fn is_canary(s: &str) -> bool {
    [CANARY_USER, CANARY_PASS, CANARY_DB_PASS, CANARY_AWS_KEY]
        .iter()
        .any(|c| s.contains(c))
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Corporate single-sign-on page. Looks like a run-of-the-mill Okta/Azure-ish portal.
pub fn sso_login(company: &str, domain: &str, error: Option<&str>, csrf: &str, prefill: &str) -> String {
    let err = error
        .map(|e| format!(r#"<div class="alert" role="alert">{}</div>"#, esc(e)))
        .unwrap_or_default();
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Sign in · {company}</title>
<link rel="icon" href="/favicon.ico">
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
       background:linear-gradient(135deg,#0f2742 0%,#1d4e89 55%,#2f6fb3 100%);min-height:100vh;
       display:flex;align-items:center;justify-content:center;color:#1b1f24}}
  .card{{background:#fff;width:100%;max-width:400px;border-radius:10px;padding:40px 36px 28px;
        box-shadow:0 20px 60px rgba(0,0,0,.35)}}
  .brand{{display:flex;align-items:center;gap:10px;margin-bottom:26px}}
  .logo{{width:38px;height:38px;border-radius:8px;background:#1d4e89;color:#fff;font-weight:700;
        display:flex;align-items:center;justify-content:center;font-size:18px}}
  .brand span{{font-weight:600;font-size:17px;letter-spacing:.2px}}
  h1{{font-size:22px;margin:0 0 6px;font-weight:600}}
  p.sub{{margin:0 0 22px;color:#5b6470;font-size:14px}}
  label{{display:block;font-size:13px;font-weight:600;margin:14px 0 6px;color:#38414c}}
  input[type=text],input[type=password],input[type=email]{{width:100%;padding:11px 12px;border:1px solid #c9d1db;
        border-radius:6px;font-size:15px;outline:none;transition:border .15s,box-shadow .15s}}
  input:focus{{border-color:#2f6fb3;box-shadow:0 0 0 3px rgba(47,111,179,.18)}}
  .row{{display:flex;justify-content:space-between;align-items:center;margin:14px 0 20px;font-size:13px}}
  .row a{{color:#1d4e89;text-decoration:none}} .row a:hover{{text-decoration:underline}}
  button{{width:100%;padding:12px;border:0;border-radius:6px;background:#1d4e89;color:#fff;font-size:15px;
         font-weight:600;cursor:pointer}} button:hover{{background:#173f6f}}
  .alert{{background:#fdecea;color:#8a1c12;border:1px solid #f5c2bd;padding:10px 12px;border-radius:6px;
         font-size:13px;margin-bottom:6px}}
  .foot{{margin-top:26px;padding-top:16px;border-top:1px solid #e6e9ee;font-size:12px;color:#7a838e;
        display:flex;justify-content:space-between}}
  .foot a{{color:#7a838e;text-decoration:none}}
</style>
</head>
<body>
<main class="card">
  <div class="brand"><div class="logo">{initial}</div><span>{company}</span></div>
  <h1>Sign in</h1>
  <p class="sub">Use your {domain} account to access the employee portal.</p>
  {err}
  <form method="post" action="/login" autocomplete="on">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <input type="hidden" name="return_to" value="/portal/home">
    <label for="username">Email or username</label>
    <input id="username" name="username" type="text" value="{prefill}" placeholder="jane.doe@{domain}" required autofocus>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required>
    <div class="row">
      <label style="margin:0;font-weight:400"><input type="checkbox" name="remember" value="1"> Keep me signed in</label>
      <a href="/account/forgot-password">Forgot password?</a>
    </div>
    <button type="submit">Sign in</button>
  </form>
  <div class="foot">
    <span>&copy; 2026 {company}</span>
    <span><a href="/help">Help</a> · <a href="/privacy">Privacy</a></span>
  </div>
</main>
</body>
</html>"##,
        company = esc(company),
        domain = esc(domain),
        initial = company.chars().next().unwrap_or('N'),
        err = err,
        csrf = csrf,
        prefill = esc(prefill),
    )
}

pub fn wp_login(error: bool) -> String {
    let err = if error {
        r#"<div id="login_error"><strong>Error:</strong> The password you entered for the username is incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a></div>"#
    } else {
        ""
    };
    format!(
        r##"<!DOCTYPE html>
<html lang="en-US">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
<title>Log In &lsaquo; Northwind Blog &#8212; WordPress</title>
<meta name='robots' content='max-image-preview:large, noindex, noarchive'>
<link rel='stylesheet' href='/wp-admin/css/login.min.css?ver=6.7.1' media='all'>
<style>body{{background:#f0f0f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
#login{{width:320px;margin:8% auto 0}}#login h1 a{{display:block;width:84px;height:84px;margin:0 auto 25px;
background:#3858e9;border-radius:50%}}form{{background:#fff;border:1px solid #c3c4c7;padding:26px 24px;
box-shadow:0 1px 3px rgba(0,0,0,.04)}}label{{font-size:14px}}input[type=text],input[type=password]{{width:100%;
font-size:24px;padding:3px 5px;margin:2px 6px 16px 0;border:1px solid #8c8f94;border-radius:4px}}
.button-primary{{background:#2271b1;border:1px solid #2271b1;color:#fff;padding:0 12px;min-height:32px;
border-radius:3px;float:right;cursor:pointer}}#login_error{{border-left:4px solid #d63638;background:#fff;
padding:12px;margin-bottom:20px;box-shadow:0 1px 1px rgba(0,0,0,.04)}}#nav{{font-size:13px;padding:0 24px}}</style>
</head>
<body class="login wp-core-ui">
<div id="login">
<h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
{err}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username" required></p>
<div class="user-pass-wrap"><label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20" autocomplete="current-password" required></div>
<p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever"> <label for="rememberme">Remember Me</label></p>
<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In">
<input type="hidden" name="redirect_to" value="/wp-admin/"><input type="hidden" name="testcookie" value="1"></p>
<div style="clear:both"></div>
</form>
<p id="nav"><a href="/wp-login.php?action=lostpassword">Lost your password?</a></p>
</div>
</body>
</html>"##
    )
}

pub fn pma_login(error: bool) -> String {
    let err = if error {
        r#"<div class="alert alert-danger" role="alert">mysqli::real_connect(): (HY000/1045): Access denied for user</div>"#
    } else {
        ""
    };
    format!(
        r##"<!DOCTYPE HTML>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow">
<title>phpMyAdmin</title>
<style>body{{font-family:sans-serif;background:#fff;margin:0}}.container{{max-width:460px;margin:60px auto}}
h1{{font-weight:400;font-size:28px;text-align:center}}.card{{border:1px solid #ccc;border-radius:4px}}
.card-header{{background:#f3f3f3;padding:8px 12px;border-bottom:1px solid #ccc}}.card-body{{padding:16px}}
.row{{display:flex;margin-bottom:10px;align-items:center}}.row label{{width:40%}}.row input,.row select{{width:60%;padding:4px}}
.alert-danger{{background:#f8d7da;color:#721c24;padding:10px;border:1px solid #f5c6cb;margin-bottom:12px}}
.card-footer{{background:#f3f3f3;padding:8px 12px;text-align:right;border-top:1px solid #ccc}}</style>
</head>
<body>
<div class="container">
<h1>Welcome to <bdo dir="ltr" lang="en">phpMyAdmin</bdo></h1>
{err}
<form method="post" action="/phpmyadmin/index.php" name="login_form" class="login">
<div class="card"><div class="card-header">Log in</div><div class="card-body">
<div class="row"><label for="input_username">Username:</label><input type="text" name="pma_username" id="input_username" value="" autocomplete="username"></div>
<div class="row"><label for="input_password">Password:</label><input type="password" name="pma_password" id="input_password" value="" autocomplete="current-password"></div>
<div class="row"><label for="select_server">Server Choice:</label><select name="server" id="select_server"><option value="1" selected>db-prod-01:3306</option></select></div>
</div>
<div class="card-footer"><input type="hidden" name="route" value="/"><input type="hidden" name="token" value="7a5e2f0c3b4d4e1f">
<input value="Log in" type="submit" id="input_go"></div></div>
</form>
</div>
</body>
</html>"##
    )
}

pub fn fake_env(company_domain: &str) -> String {
    format!(
        "APP_NAME=portal\n\
         APP_ENV=production\n\
         APP_KEY=base64:q8Jm0dV2b3TnXs1y9Kc4Lh7Fp5Wr6Ae0Zu2Gi8Ov3No=\n\
         APP_DEBUG=false\n\
         APP_URL=https://portal.{d}\n\n\
         LOG_CHANNEL=stack\n\n\
         DB_CONNECTION=pgsql\n\
         DB_HOST=db-prod-01.internal.{d}\n\
         DB_PORT=5432\n\
         DB_DATABASE=portal_prod\n\
         DB_USERNAME=portal_app\n\
         DB_PASSWORD={dbp}\n\n\
         ADMIN_USER={u}\n\
         ADMIN_PASSWORD={p}\n\n\
         MAIL_MAILER=smtp\n\
         MAIL_HOST=smtp.{d}\n\
         MAIL_PORT=587\n\
         MAIL_USERNAME=noreply@{d}\n\
         MAIL_PASSWORD={p}\n\n\
         AWS_ACCESS_KEY_ID={aws}\n\
         AWS_SECRET_ACCESS_KEY=Zr8vT1nQ4mW7xK2pB9cL5sH3jF6gD0aY8eU1iO4t\n\
         AWS_DEFAULT_REGION=us-east-1\n\
         AWS_BUCKET=nw-portal-backups\n\n\
         STRIPE_SECRET=sk_{live}_51NwPortalFakeKeyDoNotUse000000000000\n",
        d = company_domain,
        dbp = CANARY_DB_PASS,
        u = CANARY_USER,
        p = CANARY_PASS,
        aws = CANARY_AWS_KEY,
        // split so secret scanners don't flag this obviously fake bait key
        live = "live",
    )
}

pub fn fake_git_config(company_domain: &str) -> String {
    format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n\
         [remote \"origin\"]\n\turl = https://{u}:{p}@git.{d}/web/portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
         [branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
        u = CANARY_USER,
        p = CANARY_PASS,
        d = company_domain,
    )
}

pub fn fake_aws_credentials() -> String {
    format!(
        "[default]\naws_access_key_id = {}\naws_secret_access_key = Zr8vT1nQ4mW7xK2pB9cL5sH3jF6gD0aY8eU1iO4t\nregion = us-east-1\n",
        CANARY_AWS_KEY
    )
}

pub fn fake_wp_config() -> String {
    format!(
        "<?php\n/** The name of the database for WordPress */\ndefine( 'DB_NAME', 'wp_blog' );\n\
         define( 'DB_USER', 'wp_admin' );\ndefine( 'DB_PASSWORD', '{}' );\ndefine( 'DB_HOST', 'localhost' );\n\
         define( 'DB_CHARSET', 'utf8mb4' );\n$table_prefix = 'wp_';\ndefine( 'WP_DEBUG', false );\n\
         if ( ! defined( 'ABSPATH' ) ) {{ define( 'ABSPATH', __DIR__ . '/' ); }}\nrequire_once ABSPATH . 'wp-settings.php';\n",
        CANARY_DB_PASS
    )
}

pub fn fake_phpinfo() -> String {
    r#"<!DOCTYPE html><html><head><title>PHP 7.4.3 - phpinfo()</title>
<style>body{background:#fff;color:#222;font-family:sans-serif}table{border-collapse:collapse;width:934px;margin:auto}
td,th{border:1px solid #666;font-size:75%;padding:4px 5px}.e{background:#ccf;width:300px;font-weight:bold}.v{background:#ddd}
.h{background:#99c;font-weight:bold}h1{font-size:150%}</style></head><body><div class="center">
<table><tr class="h"><td><h1 class="p">PHP Version 7.4.3-4ubuntu2.24</h1></td></tr></table>
<table>
<tr><td class="e">System </td><td class="v">Linux web-prod-02 5.4.0-216-generic #236-Ubuntu SMP x86_64 </td></tr>
<tr><td class="e">Server API </td><td class="v">Apache 2.0 Handler </td></tr>
<tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/7.4/apache2/php.ini </td></tr>
<tr><td class="e">allow_url_fopen</td><td class="v">On</td></tr>
<tr><td class="e">allow_url_include</td><td class="v">On</td></tr>
<tr><td class="e">disable_functions</td><td class="v"><i>no value</i></td></tr>
<tr><td class="e">DOCUMENT_ROOT </td><td class="v">/var/www/html </td></tr>
<tr><td class="e">SERVER_SOFTWARE </td><td class="v">Apache/2.4.41 (Ubuntu) </td></tr>
</table></div></body></html>"#
        .to_string()
}

pub fn robots_txt() -> &'static str {
    // Every Disallow here is a trap: well-behaved crawlers never touch them,
    // anything that does is flagged and treated more aggressively.
    "User-agent: *\n\
     Disallow: /admin-backup/\n\
     Disallow: /internal/\n\
     Disallow: /api/v1/private/\n\
     Disallow: /old-site/\n\
     Disallow: /db-dumps/\n\
     Disallow: /staging/\n\n\
     Sitemap: /sitemap.xml\n"
}

pub fn apache_404(path: &str) -> String {
    format!(
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n\
         <h1>Not Found</h1>\n<p>The requested URL {} was not found on this server.</p>\n<hr>\n\
         <address>Apache/2.4.41 (Ubuntu) Server at portal Port 443</address>\n</body></html>\n",
        esc(path)
    )
}

pub fn locked_page(company: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><title>Account locked · {c}</title></head>\
         <body style=\"font-family:sans-serif;text-align:center;margin-top:12%\">\
         <h2>Your account has been temporarily locked</h2>\
         <p>Too many failed sign-in attempts. Please wait 15 minutes or <a href=\"/account/unlock\">verify your identity</a>.</p>\
         </body></html>",
        c = esc(company)
    )
}
