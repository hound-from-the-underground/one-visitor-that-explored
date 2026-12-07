-- One Visitor That Explored: the queries.
-- PostgreSQL. Map the names to your own store:
--
--   http_events(source_ip inet, seen_at timestamptz, method text, path text,
--               user_agent text, ja4 text, served boolean,
--               is_login boolean, username text, password text)
--
--   ja4     = the JA4 TLS client fingerprint your sensor computed for the connection
--             (null on a plain-HTTP door).
--   served  = true when the decoy had a real answer, false when it fell through to
--             its own not-found page.
--
--   scripted_tls(key text primary key, stack text)
--             the output of `ja4_key.py --table`, loaded as a table.

-- 0. The comparison key, in SQL. Same rule as ja4_key.py: protocol + TLS version +
--    cipher count + cipher hash + extension hash. The SNI flag, the extension count
--    and ALPN are dropped, because a client that connects to a bare IP address sends
--    no server_name extension.
CREATE OR REPLACE FUNCTION ja4_key(ja4 text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN ja4 ~ '^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$'
              THEN substr(ja4, 1, 3) || substr(ja4, 5, 2) || substr(ja4, 11)
         END
$$;

-- 1. A browser's name on a script's TLS stack.
--    How many of the requests that claim to be a browser came from a scripting runtime?
SELECT coalesce(t.stack, '(no recorded scripting stack)') AS tls_stack,
       count(*)                                           AS requests,
       count(DISTINCT e.source_ip)                        AS sources
FROM   http_events e
LEFT   JOIN scripted_tls t ON t.key = ja4_key(e.ja4)
WHERE  e.ja4 IS NOT NULL
  AND  e.user_agent LIKE 'Mozilla/5.0%'
  AND  (e.user_agent LIKE '%Chrome/%' OR e.user_agent LIKE '%Firefox/%' OR e.user_agent LIKE '%Safari/%')
  AND  e.seen_at > now() - interval '90 days'
GROUP  BY 1
ORDER  BY requests DESC;

-- 2. Breadth: how many distinct paths did each source ask for?
--    Expect this to be dominated by wordlists. It is a way to find candidates to
--    read, not a detector.
SELECT source_ip,
       count(*)                                        AS requests,
       count(DISTINCT path)                            AS distinct_paths,
       count(DISTINCT path) FILTER (WHERE served)      AS served_paths,
       count(DISTINCT username)                        AS usernames,
       round(extract(epoch FROM max(seen_at) - min(seen_at)) / 60) AS span_minutes
FROM   http_events
WHERE  seen_at > now() - interval '30 days'
GROUP  BY source_ip
HAVING count(DISTINCT path) >= 50
ORDER  BY distinct_paths DESC;

-- 3. Rarity: of a broad source's paths, how many did nobody else ask for?
--    This removes the public wordlists. Private wordlists and scanners that put a
--    random token in every URL remain, so read the result, do not alert on it.
WITH asked AS (
  SELECT DISTINCT source_ip, path
  FROM   http_events
  WHERE  seen_at > now() - interval '30 days'
), popularity AS (
  SELECT path, count(*) AS sources FROM asked GROUP BY path
), broad AS (
  SELECT source_ip FROM asked GROUP BY source_ip HAVING count(*) >= 50
)
SELECT a.source_ip,
       count(*)                                    AS distinct_paths,
       count(*) FILTER (WHERE p.sources = 1)       AS only_this_source,
       round(100.0 * count(*) FILTER (WHERE p.sources = 1) / count(*)) AS only_this_source_pct
FROM   asked a
JOIN   broad b USING (source_ip)
JOIN   popularity p USING (path)
GROUP  BY a.source_ip
ORDER  BY only_this_source_pct DESC, distinct_paths DESC;

-- 4. One sitting, counted. A web visit is one connection per request on most
--    honeypots, so a per-session view shows it in hundreds of pieces. Count the
--    whole visit instead. :source and the two times are yours to supply.
--    The credential pairs are counted, never listed.
SELECT count(*)                                         AS requests,
       count(*) FILTER (WHERE method = 'POST')          AS posts,
       count(DISTINCT path)                             AS distinct_paths,
       count(DISTINCT path) FILTER (WHERE served)       AS served_paths,
       count(DISTINCT path) FILTER (WHERE NOT served)   AS not_found_paths,
       count(*) FILTER (WHERE is_login)                 AS login_attempts,
       count(DISTINCT username) FILTER (WHERE is_login) AS usernames,
       count(DISTINCT (username, password)) FILTER (WHERE is_login) AS credential_pairs
FROM   http_events
WHERE  source_ip = :'source'
  AND  seen_at BETWEEN :'from' AND :'to';

-- 5. Rhythm: pauses followed by a burst. On its own this does NOT separate an agent
--    from a person debugging an exploit; six of our 33 sources show it. It is here
--    so you can see that for yourself.
WITH gaps AS (
  SELECT source_ip, seen_at,
         extract(epoch FROM seen_at - lag(seen_at) OVER w)  AS gap,
         extract(epoch FROM lead(seen_at) OVER w - seen_at) AS next_gap
  FROM   http_events
  WHERE  seen_at > now() - interval '30 days'
  WINDOW w AS (PARTITION BY source_ip ORDER BY seen_at)
)
SELECT source_ip,
       count(*) FILTER (WHERE gap BETWEEN 8 AND 180)                  AS pauses,
       count(*) FILTER (WHERE gap BETWEEN 8 AND 180 AND next_gap < 2) AS bursts_after_a_pause
FROM   gaps
GROUP  BY source_ip
HAVING count(*) FILTER (WHERE gap BETWEEN 8 AND 180 AND next_gap < 2) >= 5
ORDER  BY bursts_after_a_pause DESC;
