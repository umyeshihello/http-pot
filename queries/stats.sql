-- Run with: docker compose exec -T db psql -U pot pot < queries/stats.sql

\echo '== Last 24h overview =='
SELECT count(*)                                   AS requests,
       count(DISTINCT ip)                         AS unique_ips,
       count(*) FILTER (WHERE flagged)            AS flagged_requests,
       round((coalesce(sum(held_secs), 0) / 3600)::numeric, 2) AS bot_hours_wasted,
       pg_size_pretty(coalesce(sum(held_bytes), 0)) AS bytes_dribbled
FROM requests WHERE ts > now() - interval '24 hours';

\echo '== Tactics served =='
SELECT tactic, count(*) AS n,
       round(avg(held_secs)::numeric, 1) AS avg_held_s,
       round(max(held_secs)::numeric, 1) AS max_held_s
FROM requests GROUP BY tactic ORDER BY n DESC;

\echo '== Top IPs =='
SELECT ip, country, count(*) AS hits, bool_or(flagged) AS flagged,
       round(coalesce(sum(held_secs), 0)::numeric / 60, 1) AS minutes_wasted
FROM requests GROUP BY ip, country ORDER BY hits DESC LIMIT 20;

\echo '== Top paths =='
SELECT path, count(*) AS hits FROM requests GROUP BY path ORDER BY hits DESC LIMIT 25;

\echo '== Top user agents =='
SELECT left(user_agent, 90) AS user_agent, count(*) FROM requests
GROUP BY 1 ORDER BY 2 DESC LIMIT 15;

\echo '== Most tried credentials =='
SELECT username, password, count(*) AS tries, count(DISTINCT ip) AS ips
FROM credentials GROUP BY username, password ORDER BY tries DESC LIMIT 25;

\echo '== Credentials by portal =='
SELECT portal, count(*) FROM credentials GROUP BY portal ORDER BY 2 DESC;

\echo '== Honeytoken replays (someone used creds from a bait file) =='
SELECT ts, ip, country, portal, username, password FROM credentials
WHERE canary_hit ORDER BY ts DESC LIMIT 20;

\echo '== Countries =='
SELECT coalesce(country, '??') AS country, count(*) FROM requests GROUP BY 1 ORDER BY 2 DESC LIMIT 15;
