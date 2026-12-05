-- ct_db_schema.sql
--
-- ClickHouse schema for analysing Certificate Transparency data loaded from
-- certstream by certstream-clickhouse (cmd/certstream-clickhouse).
--
-- Design goals: a single analyst, queries of a few seconds are fine, one row
-- per certificate (a precertificate and its final certificate, and copies of
-- either from several logs, collapse to one row), and fast lookups by SAN
-- name and registrable domain, and organisation search by substring.
--
-- Layout:
--   ctlogs.certs             one row per certificate (the only table the loader writes)
--   ctlogs.cert_fqdns        SAN names, reversed, for exact and subdomain search
--   ctlogs.cert_reg_domains  registrable domains, for exact search and counts
--   ctlogs.cert_stats_daily  daily counts per CA, kept beyond the retention window
--
-- Organisation search needs no table of its own: most certificates are DV
-- with an empty subject_o, so a substring search over that column of certs
-- reads little data and is fast enough (Section 5, 5e). Searching SAN names
-- or domains in certs' arrays would read every row, which is what the two
-- lookup tables avoid.
--
-- The lookup tables hold the certificate's key, (nb_date, na_date,
-- serial_number), so a lookup joins back to certs through its primary index.
-- Example queries are in Section 5.
--
-- Apply with:
--   clickhouse-client --multiquery < ct_db_schema.sql
--
-- The materialized views run as the user who creates them (SQL SECURITY
-- DEFINER), so the loader's user needs only:
--   GRANT INSERT ON ctlogs.certs TO loader;

CREATE DATABASE IF NOT EXISTS ctlogs;

-- =============================================================================
-- Section 1: ctlogs.certs
-- =============================================================================
--
-- Deduplication. Every copy of a certificate has the same validity dates and
-- serial number: a precertificate and its final certificate share the
-- TBSCertificate apart from the poison and SCT extensions, and each is
-- usually logged in several logs. ReplacingMergeTree collapses rows with an
-- equal ORDER BY key when it merges parts, so the key is exactly that
-- identity and nothing else. Which copy survives does not matter.
--
-- Merges are not immediate: until the parts holding the copies merge, a
-- plain count() can include duplicates of recent certificates. Use FINAL (or
-- the uniq-based stats table) when exact counts matter; see Section 5.
--
-- Order. nb_date leads because most analysis is by issue date ("issued in
-- the last 30 days"), which then reads only those days. It also means new
-- rows sort near the end of the key range, so new parts overlap little with
-- the older, merged ones. That makes both merging and FINAL cheaper than
-- leading with na_date, where new certificates spread over months ahead.
--
-- Partitioning and retention. Partitions are by expiry month, the column
-- the TTL uses, so retention drops whole partitions (ttl_only_drop_parts)
-- instead of rewriting parts. Every copy of a certificate lands in the same
-- partition, so deduplication is never split across partitions. A partition
-- stops receiving new rows once no newly issued certificate can expire in
-- that month; min_age_to_force_merge_seconds then merges it into one part
-- once, which leaves it fully deduplicated.
--
-- Change the retention period by editing the TTL here and on the lookup
-- tables; the stats table keeps everything.

CREATE TABLE IF NOT EXISTS ctlogs.certs
(
    -- Identity --------------------------------------------------------------
    nb_date            Date,                     -- toDate(not_before); in ORDER BY
    na_date            Date,                     -- toDate(not_after);  in ORDER BY and PARTITION BY
    serial_number      String,                   -- lowercase hex as certstream sends it; in ORDER BY
    fingerprint_sha256 FixedString(32),          -- raw SHA-256 of the copy that survived

    -- Where the surviving copy was logged -------------------------------------
    ct_log_url   LowCardinality(String),
    ct_log_index UInt64,

    -- Issuer ------------------------------------------------------------------
    issuer_ki String,                            -- raw AuthorityKeyIdentifier bytes, any length
    issuer_cn LowCardinality(String),
    ca_owner  LowCardinality(String),            -- CA owner from CCADB, or "unknown"

    -- Validity ----------------------------------------------------------------
    not_before DateTime('UTC'),
    not_after  DateTime('UTC'),
    lifetime_days UInt16 MATERIALIZED dateDiff('day', not_before, not_after),

    -- Subject -----------------------------------------------------------------
    subject_c     LowCardinality(String),
    subject_cn    String,
    subject_o     String,
    subject_st    LowCardinality(String),
    subject_extra Map(String, String),           -- L, OU, street, postalCode, serialNumber when present

    -- Key / signature ---------------------------------------------------------
    key_type LowCardinality(String),             -- RSA, ECDSA, DSA or Unknown
    key_size UInt16,                             -- 0 when unknown
    sig_alg  LowCardinality(String),

    -- Names -------------------------------------------------------------------
    san_identities Array(String),                -- DNS SANs plus the CN when it is not among them
    reg_domains    Array(String),                -- registrable domains (PSL eTLD+1) of san_identities
    san_count      UInt16,
    single_sans    UInt16,
    wildcard_sans  UInt16,

    -- Classification ----------------------------------------------------------
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4),
    cert_type       LowCardinality(String),      -- Single, Multi or Wildcard
    is_ca           Bool,

    -- When this copy was inserted. Informational only: it is not the
    -- ReplacingMergeTree version, since it does not matter which copy wins.
    ingested_at DateTime DEFAULT now(),

    -- A single row breaking either constraint makes ClickHouse reject the
    -- whole insert, so the loader drops such rows before sending them.
    CONSTRAINT chk_not_after_bounded CHECK not_after < toDateTime('2061-01-01 00:00:00'),
    CONSTRAINT chk_validity_order CHECK not_before <= not_after,

    -- Let queries filtering on a less common CA skip granules. They cannot
    -- help for the largest CAs, which appear in every granule.
    INDEX idx_issuer_cn issuer_cn TYPE set(1000) GRANULARITY 1,
    INDEX idx_ca_owner  ca_owner  TYPE set(500)  GRANULARITY 1
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (nb_date, na_date, serial_number)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1,
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

-- =============================================================================
-- Section 2: ctlogs.cert_fqdns - search by SAN name
-- =============================================================================
--
-- One row per name per certificate, with the labels reversed:
-- 'www.example.com' is stored as 'com.example.www'. Every name under a domain
-- then shares a key prefix, so "example.com and all its subdomains" is a
-- range read on the primary index:
--
--   WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--
-- (the trailing dot stops 'com.examplefoo' matching). A wildcard is stored
-- under its base name with is_wildcard = 1, so the same query finds it.
-- is_wildcard is part of the key so that a certificate for both example.com
-- and *.example.com keeps both rows.
--
-- The copies of a certificate produce identical rows, which ReplacingMergeTree
-- collapses like it does in certs.

CREATE TABLE IF NOT EXISTS ctlogs.cert_fqdns
(
    fqdn_rev      String,
    is_wildcard   Bool,
    nb_date       Date,
    na_date       Date,
    serial_number String
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (fqdn_rev, is_wildcard, nb_date, na_date, serial_number)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1,
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_fqdns
TO ctlogs.cert_fqdns
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    arrayStringConcat(arrayReverse(splitByChar('.', if(startsWith(san, '*.'), substring(san, 3), san))), '.') AS fqdn_rev,
    startsWith(san, '*.') AS is_wildcard,
    nb_date,
    na_date,
    serial_number
FROM ctlogs.certs
ARRAY JOIN san_identities AS san;

-- =============================================================================
-- Section 3: ctlogs.cert_reg_domains - search and count by registrable domain
-- =============================================================================
--
-- One row per registrable domain per certificate, as certstream derived it
-- from the Public Suffix List, so 'foo.github.io' and 'bar.github.io' are
-- separate domains. Stored as written ('example.com'), since searches are
-- exact matches. A certificate counts once per domain however many of its
-- names fall under it, which makes this the table for "most popular domain".

CREATE TABLE IF NOT EXISTS ctlogs.cert_reg_domains
(
    reg_domain    String,
    nb_date       Date,
    na_date       Date,
    serial_number String
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (reg_domain, nb_date, na_date, serial_number)
TTL na_date + INTERVAL 3 MONTH DELETE
SETTINGS
    storage_policy = 'main_disk',
    ttl_only_drop_parts = 1,
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_reg_domains
TO ctlogs.cert_reg_domains
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    reg_domain,
    nb_date,
    na_date,
    serial_number
FROM ctlogs.certs
ARRAY JOIN reg_domains AS reg_domain;

-- =============================================================================
-- Section 4: ctlogs.cert_stats_daily - certificates per day per CA
-- =============================================================================
--
-- Small enough that statistics over any period return at once, and kept
-- without a TTL, so it records history after certs has dropped the rows.
--
-- It counts distinct certificates with uniq(serial_number, na_date) rather
-- than rows, so the copies of a certificate count once even before certs has
-- merged them. (Each certificate has one nb_date and one value for every
-- other column here, so all its copies land in the same group.) uniq is exact
-- up to 65,536 certificates per group and within about 1% above that.
--
-- Combine the states with uniqMerge; see Section 5.

CREATE TABLE IF NOT EXISTS ctlogs.cert_stats_daily
(
    nb_date         Date,
    ca_owner        LowCardinality(String),
    issuer_cn       LowCardinality(String),
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4),
    key_type        LowCardinality(String),
    key_size        UInt16,
    cert_type       LowCardinality(String),
    certs           AggregateFunction(uniq, String, Date)
)
ENGINE = AggregatingMergeTree
ORDER BY (nb_date, ca_owner, issuer_cn, validation_type, key_type, key_size, cert_type)
SETTINGS storage_policy = 'main_disk';

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_stats_daily
TO ctlogs.cert_stats_daily
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    nb_date,
    ca_owner,
    issuer_cn,
    validation_type,
    key_type,
    key_size,
    cert_type,
    uniqState(serial_number, na_date) AS certs
FROM ctlogs.certs
GROUP BY nb_date, ca_owner, issuer_cn, validation_type, key_type, key_size, cert_type;

-- =============================================================================
-- Section 5: example queries
-- =============================================================================
--
-- To turn a name into the reversed form used by cert_fqdns:
--   arrayStringConcat(arrayReverse(splitByChar('.', 'www.example.com')), '.')
--
-- 5a. Certificates for example.com and all its subdomains. The IN on the
-- key columns uses certs' primary index, so only the matching rows are read.
-- FINAL removes copies that have not merged yet.
--
--   SELECT not_before, not_after, issuer_cn, subject_cn, san_identities
--   FROM ctlogs.certs FINAL
--   WHERE (nb_date, na_date, serial_number) IN (
--       SELECT nb_date, na_date, serial_number
--       FROM ctlogs.cert_fqdns
--       WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--   )
--   ORDER BY not_before DESC
--   LIMIT 100;
--
-- 5b. Every distinct name under example.com, with certificate counts.
--
--   SELECT
--       arrayStringConcat(arrayReverse(splitByChar('.', fqdn_rev)), '.') AS fqdn,
--       is_wildcard,
--       count() AS certs
--   FROM ctlogs.cert_fqdns FINAL
--   WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--   GROUP BY fqdn_rev, is_wildcard
--   ORDER BY certs DESC;
--
-- 5c. Certificates for a registrable domain: as 5a with
--       FROM ctlogs.cert_reg_domains WHERE reg_domain = 'example.com'
--
-- 5d. Most popular registrable domains issued in the last 30 days. FINAL
-- makes the counts exact; without it, recent duplicates inflate them a
-- little, which rarely changes the ranking and is faster.
--
--   SELECT reg_domain, count() AS certs
--   FROM ctlogs.cert_reg_domains FINAL
--   WHERE nb_date >= today() - 30
--   GROUP BY reg_domain
--   ORDER BY certs DESC
--   LIMIT 20;
--
-- 5e. Organisations matching a substring, then one organisation's
-- certificates. These read subject_o from every row, so they use
-- uniqExact and LIMIT 1 BY on the key to ignore unmerged copies rather than
-- FINAL, which would have to merge the whole table first.
--
--   SELECT subject_o, uniqExact(nb_date, na_date, serial_number) AS certs
--   FROM ctlogs.certs
--   WHERE subject_o ILIKE '%acme%'
--   GROUP BY subject_o
--   ORDER BY certs DESC;
--
--   SELECT nb_date, subject_cn, issuer_cn, san_identities
--   FROM ctlogs.certs
--   WHERE subject_o = 'Acme Corporation'
--   LIMIT 1 BY nb_date, na_date, serial_number;
--
-- 5f. Top 20 CA owners, and top 20 issuing CAs, over the last 30 days.
--
--   SELECT ca_owner, uniqMerge(certs) AS certs
--   FROM ctlogs.cert_stats_daily
--   WHERE nb_date >= today() - 30
--   GROUP BY ca_owner
--   ORDER BY certs DESC
--   LIMIT 20;
--
--   SELECT issuer_cn, ca_owner, uniqMerge(certs) AS certs
--   FROM ctlogs.cert_stats_daily
--   WHERE nb_date >= today() - 30
--   GROUP BY issuer_cn, ca_owner
--   ORDER BY certs DESC
--   LIMIT 20;
--
-- 5g. Certificates per day by validation type.
--
--   SELECT nb_date, validation_type, uniqMerge(certs) AS certs
--   FROM ctlogs.cert_stats_daily
--   WHERE nb_date >= today() - 90
--   GROUP BY nb_date, validation_type
--   ORDER BY nb_date, validation_type;
--
-- 5h. Anything the stats table does not cover, exactly, from certs. Reads
-- only the days asked for, because nb_date leads the key.
--
--   SELECT sig_alg, lifetime_days, count() AS certs
--   FROM ctlogs.certs FINAL
--   WHERE nb_date >= today() - 7
--   GROUP BY sig_alg, lifetime_days
--   ORDER BY certs DESC;

-- =============================================================================
-- Section 6: operations
-- =============================================================================
--
-- 6a. Filling the lookup and stats tables from rows already in certs, e.g.
-- after loading certs from elsewhere or adding a table later. A view only
-- sees rows inserted after it exists. Run each once; for a large table, run
-- it one partition at a time by adding WHERE toYYYYMM(na_date) = 202701.
-- Copies already merged in certs give one row each; any others collapse
-- when the target merges.
--
--   INSERT INTO ctlogs.cert_fqdns
--   SELECT arrayStringConcat(arrayReverse(splitByChar('.', if(startsWith(san, '*.'), substring(san, 3), san))), '.'),
--          startsWith(san, '*.'), nb_date, na_date, serial_number
--   FROM ctlogs.certs ARRAY JOIN san_identities AS san;
--
--   INSERT INTO ctlogs.cert_reg_domains
--   SELECT reg_domain, nb_date, na_date, serial_number
--   FROM ctlogs.certs ARRAY JOIN reg_domains AS reg_domain;
--
--   INSERT INTO ctlogs.cert_stats_daily
--   SELECT nb_date, ca_owner, issuer_cn, validation_type, key_type, key_size, cert_type,
--          uniqState(serial_number, na_date)
--   FROM ctlogs.certs
--   GROUP BY nb_date, ca_owner, issuer_cn, validation_type, key_type, key_size, cert_type;
--
-- 6b. Moving data from an older version of this schema, whose certs table
-- has the same column names for everything kept here. Rename the old
-- database, apply this file, copy certs across, then run 6a:
--
--   RENAME DATABASE ctlogs TO ctlogs_old;
--   -- apply this file
--   INSERT INTO ctlogs.certs (nb_date, na_date, serial_number, fingerprint_sha256,
--       ct_log_url, ct_log_index, issuer_ki, issuer_cn, ca_owner, not_before, not_after,
--       subject_c, subject_cn, subject_o, subject_st, subject_extra, key_type, key_size,
--       sig_alg, san_identities, reg_domains, san_count, single_sans, wildcard_sans,
--       validation_type, cert_type, is_ca, ingested_at)
--   SELECT nb_date, na_date, serial_number, fingerprint_sha256,
--       ct_log_url, ct_log_index, issuer_ki, issuer_cn, ca_owner, not_before, not_after,
--       subject_c, subject_cn, subject_o, subject_st, subject_extra, key_type, key_size,
--       sig_alg, san_identities, reg_domains, san_count, single_sans, wildcard_sans,
--       validation_type, cert_type, is_ca, ingested_at
--   FROM ctlogs_old.certs;
--
-- Inserting into certs fires the views, so the INSERT above fills the
-- lookup and stats tables too, and 6a is not needed after it. If the old
-- table's issuer_ki is FixedString(20), wrap it as toString(issuer_ki).
--
-- 6c. How far merging has got: parts per partition, and the share of rows in
-- certs that are still duplicates (slow on a large table; add a nb_date
-- range to check recent data only).
--
--   SELECT table, partition, count() AS parts, sum(rows) AS rows
--   FROM system.parts
--   WHERE database = 'ctlogs' AND active
--   GROUP BY table, partition
--   ORDER BY table, partition;
--
--   SELECT count() AS rows, uniqExact(nb_date, na_date, serial_number) AS certs
--   FROM ctlogs.certs WHERE nb_date >= today() - 1;
