-- ct_schema.sql
--
-- Full DDL for the Certificate Transparency corpus. Read docs/DECISIONS.md
-- before touching anything here — most of what looks arbitrary is load-bearing.
-- Hard constraints this schema is built around (see CLAUDE.md): a single VPS,
-- 32 GB RAM, thousands of certs/sec ingest, a 3-month sliding retention window
-- on `not_after`, and a handful of analytical users.
--
-- Apply with:
--   clickhouse-client --multiquery < migrations/ct_schema.sql

CREATE DATABASE IF NOT EXISTS ctlogs;

-- =============================================================================
-- Section 1: ctlogs.certs — the only table streamloader writes to.
-- =============================================================================
--
-- Dedup identity is (na_date, nb_date, serial_number) — see DECISIONS.md #2.
-- ReplacingMergeTree dedups on the FULL ORDER BY tuple, not on the version
-- column; the version column only decides which of the colliding rows wins.
-- Every column in ORDER BY must be a deterministic function of the certificate
-- bytes (DECISIONS.md #3) — na_date/nb_date/serial_number all qualify, and
-- critically are identical between a precert and its final certificate.
--
-- Partition key mirrors the retention column (DECISIONS.md #4): partitioning
-- on na_date, the same column TTL drops on, turns retention into a directory
-- unlink (`ttl_only_drop_parts`) instead of a mutation, and guarantees every
-- copy of a certificate lands in the same partition so dedup can converge.

CREATE TABLE IF NOT EXISTS ctlogs.certs
(
    -- Identity ------------------------------------------------------------
    fingerprint_sha256 FixedString(32),                -- raw bytes, not hex
    -- False only for rows backfilled from a source that never carried a
    -- fingerprint at all (migrations/ct_migration_runbook.md Phase 3/4):
    -- fingerprint_sha256 for those rows is a deterministic stand-in hashed
    -- from (na_date, nb_date, serial_number), not the certificate's real
    -- X.509 SHA-256 digest — it exists only so cert_key (below) stays
    -- distinct per certificate, and will NOT match a lookup by fingerprint
    -- against crt.sh or any other external source. Defaults true because
    -- every row the live streamloader pipeline writes has a real one —
    -- Validate() in internal/ctstore/parse.go rejects anything else outright
    -- — so the pipeline never needs to set this explicitly.
    has_real_fingerprint Bool DEFAULT true,
    serial_number       String,                        -- hex; see DECISIONS.md #13, do not unhex

    -- CT log provenance -----------------------------------------------------
    crt_sh_id           UInt64,
    ct_log_url           LowCardinality(String),
    ct_log_index         UInt64,

    -- Issuer ----------------------------------------------------------------
    issuer_ca_id        UInt32,                        -- was UInt16; crt.sh ca.id overflowed it
    -- String, not FixedString(20): RFC 5280 only requires the
    -- AuthorityKeyIdentifier's keyIdentifier to be an OCTET STRING, with no
    -- mandated length. 20 bytes (a SHA-1 of the issuer's public key, RFC
    -- 5280 §4.2.1.2 method (1)) is the overwhelmingly common case but not
    -- universal — some CAs use a SHA-256-based identifier or another
    -- construction. This used to be FixedString(20), which either rejected
    -- or (every ingest path) silently zeroed every other CA's AKI rather
    -- than erroring, hiding the loss. Payload only, never in ORDER BY, so
    -- widening it is free.
    issuer_ki             String,                        -- raw AKI bytes, whatever length the CA used
    issuer_cn             LowCardinality(String),
    ca_owner              LowCardinality(String),         -- payload only — NEVER in ORDER BY, see DECISIONS.md #3

    -- Validity ----------------------------------------------------------------
    not_before DateTime('UTC'),
    not_after  DateTime('UTC'),
    -- DEFAULT, not MATERIALIZED: sent by the client anyway (free to compute
    -- there), but a DEFAULT lets ad-hoc inserts omit them safely.
    nb_date Date DEFAULT toDate(not_before),
    na_date Date DEFAULT toDate(not_after),
    -- MATERIALIZED: never send this. dateDiff can go negative on malformed
    -- input, which is exactly the kind of row Validate() should have dropped
    -- client-side, so there is no reason to trust a client-supplied value here.
    lifetime_days UInt16 MATERIALIZED dateDiff('day', not_before, not_after),

    -- Subject -----------------------------------------------------------------
    -- Four named RDNs cover the overwhelming majority of certificates; anything
    -- rarer (organizational unit, email, street address, postal code,
    -- unrecognised OIDs, ...) goes in subject_extra rather than growing this
    -- list per-oddity. subject_ou and subject_email were dropped as named
    -- columns — low, inconsistent signal, not worth the dedicated storage.
    subject_c            LowCardinality(String),
    subject_cn            String,
    subject_o             String,
    subject_st            LowCardinality(String),
    subject_extra         Map(String, String),

    -- Key / signature -----------------------------------------------------------
    key_type LowCardinality(String),
    key_size UInt16,                       -- 0 if unknown — see docs/INGEST_NOTES.md §9
    sig_alg  LowCardinality(String),

    -- Names -----------------------------------------------------------------
    san_identities Array(String),
    reg_domains     Array(String),
    san_count      UInt16,
    single_sans    UInt16,
    wildcard_sans  UInt16,

    -- Classification --------------------------------------------------------
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4),
    cert_type        LowCardinality(String),
    is_ca             Bool,

    -- Ingest bookkeeping ------------------------------------------------------
    -- Deliberately the ReplacingMergeTree version parameter directly, not a
    -- separate derived column: whichever row was ingested most recently
    -- wins on merge, full stop. There is no entry_type (precert vs final)
    -- distinction anywhere in this table, by design — see DECISIONS.md #15.
    -- A precert and its final certificate share (na_date, nb_date,
    -- serial_number) and therefore the subject/SAN/validity content this
    -- schema is queried for; which of the two happens to produce the
    -- surviving row is irrelevant to that content, so there is nothing for
    -- a version column to need to get right beyond "latest wins." Any
    -- client can stream in a precert's data, a final certificate's data,
    -- both, in any order, any number of times, from any number of
    -- uncoordinated writers, and this converges to exactly one row with no
    -- dedup logic required on the client side at all.
    ingested_at DateTime DEFAULT now(),
    -- 8-byte hash used as the join key from cert_identities / cert_reg_domains
    -- back to this table, instead of carrying the full 32-byte fingerprint
    -- through a 3-5x fan-out. Expected collisions across ~4B certs: ~0.4 — see
    -- DECISIONS.md #7. NEVER send this; it is MATERIALIZED.
    --
    -- Hashed from (na_date, nb_date, serial_number) — this table's own dedup
    -- identity (DECISIONS.md #2) — NOT from fingerprint_sha256. A precert and
    -- its final certificate share na_date/nb_date/serial (same TBSCertificate
    -- modulo the poison/SCT extensions) but have DIFFERENT fingerprints — so
    -- hashing the fingerprint gave the pair two different cert_key values.
    -- certs itself still collapsed the pair correctly via ORDER BY, but every
    -- downstream consumer of cert_key did not: cert_identities/cert_reg_domains
    -- carried one copy of every SAN/domain per entry instead of one total,
    -- and every uniqState(cert_key) rollup (subject_orgs, cert_stats_daily,
    -- suffix_stats_daily) double-counted every certificate that had both a
    -- precert and a final certificate ingested — which is effectively all of
    -- them. Hashing the dedup identity instead makes cert_key identical
    -- across the pair, so all of that collapses the same way certs itself
    -- already did.
    cert_key UInt64 MATERIALIZED sipHash64(na_date, nb_date, serial_number),

    CONSTRAINT chk_not_after_bounded CHECK not_after < toDateTime('2061-01-01 00:00:00'),
    CONSTRAINT chk_validity_order CHECK not_before <= not_after,

    -- `set(N)` is exact (not probabilistic) when a granule holds fewer than N
    -- distinct values — true of both issuer_cn and ca_owner within an 8192-row
    -- granule. Strictly better than a bloom filter for these. See
    -- DECISIONS.md #6.
    INDEX idx_issuer_cn issuer_cn TYPE set(1000) GRANULARITY 1,
    INDEX idx_ca_owner ca_owner TYPE set(500) GRANULARITY 1,

    -- Plain range index for numeric filtering (e.g. "certs with >20 SANs");
    -- cheap because it's four integers per granule, not a probabilistic filter.
    INDEX idx_san_count san_count TYPE minmax GRANULARITY 4,

    -- Backs the second step of two-step organisation search (DECISIONS.md #10):
    -- subject_orgs resolves an ILIKE guess to an exact string cheaply, then this
    -- index serves the equality predicate against subject_o here. Sized per the
    -- rule in DECISIONS.md #6 — ~10 bits per DISTINCT token per granule for a 1%
    -- false-positive rate, not per row. The figure below is a starting point;
    -- re-measure with Section 6b before trusting it at scale.
    INDEX idx_subject_o_token subject_o TYPE tokenbf_v1(4096, 4, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(na_date)
PRIMARY KEY (na_date, nb_date, serial_number)
ORDER BY (na_date, nb_date, serial_number)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    index_granularity = 8192,
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1,
    -- Forces whole-partition merges for parts that stop getting fresh writes,
    -- so duplicates converge without waiting on size-tiered merge to notice
    -- them. Paired with the nightly OPTIMIZE in Section 6e. See DECISIONS.md #5.
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

-- =============================================================================
-- Section 2: ctlogs.cert_identities — reverse-labelled FQDN search.
-- =============================================================================
--
-- Stores 'com.example.www', not 'www.example.com' (DECISIONS.md #7). Reversing
-- labels turns "every certificate under example.com" into a primary-key range
-- scan via startsWith, which ClickHouse can push into the primary index:
--
--   WHERE identity_rev = 'com.example' OR startsWith(identity_rev, 'com.example.')
--
-- The trailing dot matters: without it, 'com.examplefoo' matches too.
-- Wildcards are stored under their base name with is_wildcard = 1, so the same
-- query finds them.

CREATE TABLE IF NOT EXISTS ctlogs.cert_identities
(
    identity_rev String,
    is_wildcard  Bool,
    cert_key     UInt64,   -- join key back to certs
    nb_date      Date,
    na_date      Date,

    INDEX idx_nb_date nb_date TYPE minmax GRANULARITY 4
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (identity_rev, na_date, cert_key)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    index_granularity = 8192,
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_identities
TO ctlogs.cert_identities
AS
SELECT
    multiIf(
        startsWith(san, '*.'),
        arrayStringConcat(arrayReverse(splitByChar('.', substring(san, 3))), '.'),
        arrayStringConcat(arrayReverse(splitByChar('.', san)), '.')
    ) AS identity_rev,
    startsWith(san, '*.') AS is_wildcard,
    cert_key,
    nb_date,
    na_date
FROM ctlogs.certs
ARRAY JOIN san_identities AS san;

-- =============================================================================
-- Section 3: ctlogs.cert_reg_domains — registrable-domain search.
-- =============================================================================
--
-- Separate from cert_identities for two independent reasons (DECISIONS.md #8):
-- reg_domains is PSL-parsed and deduplicated per certificate (~1.2 rows/cert
-- vs ~3-5 for SANs — roughly a third the size), and it gives correct entity
-- boundaries: 'foo.github.io' and 'bar.github.io' are distinct registrable
-- domains under a PSL private suffix, which a prefix scan on 'io.github.'
-- alone cannot tell apart. Exact match is the normal query; startsWith is only
-- for walking PSL private-suffix children like 'io.github.'. Carries ca_owner
-- and nb_date as payload so the dominant queries need no join back to certs.

CREATE TABLE IF NOT EXISTS ctlogs.cert_reg_domains
(
    reg_domain_rev String,
    ca_owner        LowCardinality(String),
    cert_key        UInt64,
    nb_date         Date,
    na_date         Date
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (reg_domain_rev, na_date, cert_key)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    index_granularity = 8192,
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_reg_domains
TO ctlogs.cert_reg_domains
AS
SELECT
    arrayStringConcat(arrayReverse(splitByChar('.', domain)), '.') AS reg_domain_rev,
    ca_owner,
    cert_key,
    nb_date,
    na_date
FROM ctlogs.certs
ARRAY JOIN reg_domains AS domain;

-- =============================================================================
-- Section 4: ctlogs.subject_orgs — two-step organisation search.
-- =============================================================================
--
-- DECISIONS.md #10: most of the corpus is DV with no O field, so distinct
-- organisation strings number in the low millions — ILIKE here is
-- milliseconds. The analyst picks an exact string, then an equality predicate
-- hits certs.subject_o, served by idx_subject_o_token (Section 1).
--
-- AggregatingMergeTree cannot un-count rows that age out of the retention
-- window, so this table does NOT track the live window incrementally forever —
-- it is rebuilt from scratch weekly (Section 6c) and swapped in with
-- EXCHANGE TABLES. The MV below feeds the *live* table between rebuilds.

CREATE TABLE IF NOT EXISTS ctlogs.subject_orgs
(
    subject_o  String,
    cert_count AggregateFunction(uniq, UInt64),
    first_seen SimpleAggregateFunction(min, Date),
    last_seen  SimpleAggregateFunction(max, Date)
)
ENGINE = AggregatingMergeTree
ORDER BY subject_o
SETTINGS storage_policy = 'main_disk';

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_subject_orgs
TO ctlogs.subject_orgs
AS
SELECT
    subject_o,
    uniqState(cert_key)  AS cert_count,
    -- SimpleAggregateFunction columns take the plain aggregate result, not a
    -- *State() combinator — the merge behaviour lives in the column type.
    min(nb_date) AS first_seen,
    max(nb_date) AS last_seen
FROM ctlogs.certs
WHERE subject_o != ''
GROUP BY subject_o;

-- =============================================================================
-- Section 5: daily rollups — the only place statistics queries should look.
-- =============================================================================
--
-- DECISIONS.md #9: these outlive the facts. Once a certificate ages out of the
-- 3-month window it is gone permanently; these rollups are the only remaining
-- record, which is why they carry NO TTL. Back them up separately —
-- regenerating them requires the raw certificates, which will no longer exist.
--
-- uniqState(cert_key), not sum/count: within a GROUP BY on (nb_date, ...) the
-- grouping key plus cert_key is effectively the dedup identity, so uniq stays
-- correct even against unmerged parts — dashboards never wait on a merge.
-- sumState metrics are NOT duplicate-safe; treat the current day as
-- provisional for any sum-based measure.
--
-- There is no entry_type dimension anywhere in this schema (DECISIONS.md
-- #15) — certs itself carries no precert/final distinction, so there is
-- nothing to group by here either. cert_key is hashed from certs' own
-- dedup identity (na_date, nb_date, serial_number — see its comment in
-- Section 1), so a precert's and its final certificate's contributions
-- always collapse to one cert_key and therefore one uniqState entry.

CREATE TABLE IF NOT EXISTS ctlogs.cert_stats_daily
(
    nb_date         Date,
    ca_owner         LowCardinality(String),
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4),
    key_type         LowCardinality(String),
    cert_count       AggregateFunction(uniq, UInt64),
    -- Provisional for the current (still-arriving) day — see note above.
    total_sans_state SimpleAggregateFunction(sum, UInt64)
)
ENGINE = AggregatingMergeTree
ORDER BY (nb_date, ca_owner, validation_type, key_type)
SETTINGS storage_policy = 'main_disk';

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_stats_daily
TO ctlogs.cert_stats_daily
AS
SELECT
    nb_date,
    ca_owner,
    validation_type,
    key_type,
    uniqState(cert_key)     AS cert_count,
    sum(san_count)           AS total_sans_state
FROM ctlogs.certs
GROUP BY nb_date, ca_owner, validation_type, key_type;

CREATE TABLE IF NOT EXISTS ctlogs.suffix_stats_daily
(
    nb_date    Date,
    suffix      String,   -- registrable domain's public suffix, e.g. 'co.uk'
    ca_owner    LowCardinality(String),
    cert_count  AggregateFunction(uniq, UInt64)
)
ENGINE = AggregatingMergeTree
ORDER BY (nb_date, suffix, ca_owner)
SETTINGS storage_policy = 'main_disk';

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_suffix_stats_daily
TO ctlogs.suffix_stats_daily
AS
SELECT
    nb_date,
    -- Cheap suffix approximation: last two labels of the registrable domain.
    -- Good enough for industry-wide TLD statistics; it is not PSL-aware
    -- (unlike cert_reg_domains, which already did the real parsing upstream —
    -- this just takes its last two labels rather than re-deriving anything).
    arrayStringConcat(arraySlice(splitByChar('.', domain), -2), '.') AS suffix,
    ca_owner,
    uniqState(cert_key) AS cert_count
FROM ctlogs.certs
ARRAY JOIN reg_domains AS domain
GROUP BY nb_date, suffix, ca_owner;

-- =============================================================================
-- Section 6: operational SQL.
-- =============================================================================

-- 6a. Merge health — parts per partition, oldest unmerged part. A partition
-- climbing steadily instead of oscillating means merges are not converging;
-- see DECISIONS.md #5 for the four causes this schema addresses.
--
--   SELECT
--       partition,
--       count() AS parts,
--       max(bytes_on_disk) AS max_part_bytes,
--       min(modification_time) AS oldest_part
--   FROM system.parts
--   WHERE table = 'certs' AND database = 'ctlogs' AND active
--   GROUP BY partition
--   ORDER BY parts DESC
--   LIMIT 20;

-- 6b. Skip-index sizing check — distinct tokens per granule, NOT rows per
-- granule (DECISIONS.md #6). Re-run this after meaningful corpus growth and
-- resize idx_subject_o_token's tokenbf_v1 bit width accordingly: ~10 bits per
-- distinct token for a 1% false-positive rate.
--
--   SELECT
--       avg(distinct_tokens) AS avg_distinct_tokens_per_granule,
--       avg(distinct_tokens) * 10 AS recommended_bits_per_granule
--   FROM
--   (
--       SELECT
--           intDiv(rowNumberInAllBlocks(), 8192) AS granule,
--           uniqExact(token) AS distinct_tokens
--       FROM ctlogs.certs
--       -- alphaTokens matches how tokenbf_v1 itself tokenizes the column.
--       ARRAY JOIN alphaTokens(subject_o) AS token
--       WHERE subject_o != ''
--       GROUP BY granule
--   );

-- 6c. Weekly subject_orgs rebuild. AggregatingMergeTree cannot un-count rows
-- that dropped out of the retention window, so subject_orgs is rebuilt from
-- the live corpus and swapped in atomically rather than trusted to converge
-- on its own. Run this on a weekly cron.
--
--   CREATE TABLE ctlogs.subject_orgs_new AS ctlogs.subject_orgs;
--   INSERT INTO ctlogs.subject_orgs_new
--   SELECT
--       subject_o,
--       uniqState(cert_key) AS cert_count,
--       min(nb_date) AS first_seen,
--       max(nb_date) AS last_seen
--   FROM ctlogs.certs
--   WHERE subject_o != ''
--   GROUP BY subject_o;
--   EXCHANGE TABLES ctlogs.subject_orgs AND ctlogs.subject_orgs_new;
--   DROP TABLE ctlogs.subject_orgs_new;

-- 6d. Retention audit — partitions that should have dropped but haven't, and
-- the handful of permanent partitions expected from long-lived CA certs (see
-- DECISIONS.md #4, "consequences accepted").
--
--   SELECT
--       partition,
--       min(na_date) AS min_na_date,
--       max(na_date) AS max_na_date,
--       count() AS rows_remaining
--   FROM ctlogs.certs
--   WHERE na_date < today() - INTERVAL 3 MONTH
--   GROUP BY partition
--   ORDER BY partition;

-- 6e. Nightly forced merge — narrowed to partitions still receiving writes,
-- so a multi-year-old CA-certificate partition isn't rewritten needlessly.
-- Pairs with min_age_to_force_merge_seconds on the certs table (DECISIONS.md
-- #5). Run once nightly, off ingest peak. ClickHouse doesn't accept a
-- subquery in PARTITION, so a driver script issues one OPTIMIZE per partition
-- returned by the first query:
--
--   SELECT DISTINCT partition
--   FROM system.parts
--   WHERE table = 'certs' AND database = 'ctlogs' AND active
--     AND max_date >= today() - 2;
--
--   -- for each partition returned above:
--   OPTIMIZE TABLE ctlogs.certs PARTITION 'YYYYMM' FINAL;

-- 6f. Storage placement audit — every part of every table here must sit on
-- main_disk. A part on the temporary block volume is a sign storage_policy
-- was wrong at CREATE time (DECISIONS.md #7 — ALTER MODIFY SETTING
-- storage_policy only works when the new policy is a superset of the old).
--
--   SELECT table, disk_name, count() AS parts, sum(bytes_on_disk) AS bytes
--   FROM system.parts
--   WHERE database = 'ctlogs' AND active
--   GROUP BY table, disk_name
--   ORDER BY table;
