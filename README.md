# One Visitor That Explored: companion material

The method behind the article
["One Visitor That Explored"](https://wahukeza.com/research/one-visitor-that-explored):
we hunted three months of honeypot traffic for AI agents, found no published signature,
and read by hand the 33 sources that attacked one decoy VPN gateway with the same exploit chain.

| File | What it is |
|---|---|
| [ja4_key.py](ja4_key.py) | Reduces a JA4 TLS fingerprint to a key that still matches when the sensor is reached by IP address instead of by name. Also turns any CSV of recorded fingerprints into a lookup table. |
| [queries.sql](queries.sql) | Five queries: a browser's name on a script's TLS stack, breadth, rarity, one visit counted whole, and pause-then-burst rhythm. |
| [sources.csv](sources.csv) | The 33 sources, anonymised, with the class we gave each after reading it and the counts behind that class. |

## The TLS fingerprint comparison

Our decoys compute JA4 for every TLS connection. Public JA4 tables are recorded against a
host name. A client connecting to a bare IP address sends no `server_name` extension, so
its JA4 differs in three places from the published one, and a direct join matches almost
nothing. `ja4_key.py` explains the difference and removes it.

We used the fingerprint table published in
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
(`lab/tls-fingerprints/fingerprints.csv`, MIT licence). That table is not copied here; fetch
it from its authors:

```
python ja4_key.py --table fingerprints.csv > scripted_tls.tsv
```

Keep only the rows for scripting runtimes (Go, Python, Node.js, curl). Browser rows are
there for contrast and must not go into the lookup.

What a match means: the client was built on that runtime's TLS stack. Combined with a
user agent that names a browser, it means the user agent is not the client's own. It does
not tell you whether a scanner, a script or an AI agent is steering the client, and a
client that imitates a browser's handshake is not recognised at all.

## sources.csv

One row per source address that sent the exploit chain to the decoy between
2 November and 7 December 2026. Addresses are replaced by `S01` to `S33` in order of
first appearance.

- `first_seen_on_instance`: the first day the address sent anything to this instance of
  our fleet, which can be earlier than its first use of the chain.
- `class`: our reading after going through the source's requests one by one.
  - `fixed` (24): runs a fixed sequence, sometimes on several days. Nothing changes between runs.
  - `heavy-fixed` (2): hundreds of identical polling requests around each upload. Nothing learned between runs.
  - `iterating` (6): pauses, then comes back with a changed approach: renamed payloads, different suffixes, a second tool.
  - `explorer` (1): the visitor the article is about.
- `distinct_chain_header_values`: how many different values the source sent in the one
  request header the published chain uses.
- `pauses_8_to_180_s`: gaps of that length between consecutive requests inside one sitting.
- `credential_pairs`: distinct username and password pairs tried.

The point of the table is the last two classes side by side. On pauses, uploads and
header values the six iterating sources and the explorer overlap. On `distinct_paths`
and `credential_pairs` they do not.

## What is not here, on purpose

- No source addresses.
- No request header name, endpoint or payload of the exploit chain. They are in public
  write-ups of the vulnerability and add nothing to the method.
- Nothing about how the decoy answered.

## Using it

The queries are written for PostgreSQL against a generic `http_events` table described at
the top of the file. Queries 2, 3 and 5 find candidates worth reading. None of them is a
detector, and the article explains why we did not build one from them.
