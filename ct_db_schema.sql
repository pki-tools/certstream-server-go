-- ct_db_schema.sql
--
-- ClickHouse schema for Certificate Transparency data loaded from certstream
-- by certstream-clickhouse (cmd/certstream-clickhouse).
--
-- Priorities: fast queries first, then small storage. One row per
-- certificate: a precertificate and its final certificate, and the copies of
-- either in several logs, all collapse to one row, keyed on serial number.
-- Nothing records whether the surviving row came from a precertificate.
--
-- Tables:
--   ctlogs.certs             one row per certificate; the only table the loader writes
--   ctlogs.cert_fqdns        SAN names (labels reversed): lookup by name or by domain suffix
--   ctlogs.cert_reg_domains  registrable domains: lookup, and counts per CA
--   ctlogs.cert_orgs         subject organisations: lookup, and counts per CA
--   ctlogs.cert_stats_daily  approximate daily counts per CA, kept indefinitely
--
-- The lookup tables are filled by materialized views and are sorted by the
-- value searched for, so a lookup reads a few granules. Each row carries the
-- certificate's key in certs, (not_before, serial_number), so the full rows
-- are then fetched through certs' primary index. Section 6 has an example
-- query for each common question.
--
-- Retention: nothing is removed automatically. Section 7d has the queries
-- that remove certificates expired more than 200 days ago, by dropping
-- whole monthly partitions; run them when you choose. cert_stats_daily is
-- not partitioned and keeps everything.
--
-- Apply with:
--   clickhouse-client --multiquery < ct_db_schema.sql
--
-- The views run with the privileges of the user who creates them (SQL
-- SECURITY DEFINER), so the loader's user needs only:
--   GRANT INSERT ON ctlogs.certs TO loader;

CREATE DATABASE IF NOT EXISTS ctlogs;

-- =============================================================================
-- Section 1: ctlogs.certs
-- =============================================================================
--
-- Deduplication. ReplacingMergeTree keeps one row per ORDER BY key when it
-- merges parts. The key is (not_before, serial_number): the serial number is
-- the identity, and not_before is the same in every copy of a certificate,
-- so adding it changes nothing about which rows collapse. It puts the table
-- in issue order, so "issued between" reads only that range, and new rows
-- land at the end of the key range where they overlap little with merged
-- data, which keeps merges and FINAL cheap. Which copy survives, and so
-- which CT log and index are kept, is arbitrary.
--
-- Until the parts holding the copies merge, a plain count() includes them.
-- The loader drops copies it has seen recently, which removes most of them
-- before they are inserted. Use FINAL, or count distinct serial numbers, when
-- exact numbers matter; cert_stats_daily gives fast approximate counts.
--
-- Partitioning. Partitions are by expiry month, so old certificates are
-- removed by dropping whole partitions (Section 7d), which deletes files
-- instead of rewriting parts, and every copy of a certificate lands in the
-- same partition. The partition also lets "expiring between" skip other
-- months, and the minmax index on not_after narrows it further.
-- Once no new certificates can arrive for a month (it has begun), its
-- partition is merged into one part, leaving it fully deduplicated.
--
-- Storage. serial_number is stored as raw bytes, about half the size of hex.
-- issuer_ki and the other repetitive strings are LowCardinality, which
-- stores each row as a small dictionary index. Every column but the
-- fingerprint is ZSTD-compressed (about 3% smaller than the default LZ4 on
-- real data, mostly from the small columns), and not_before is also
-- delta-encoded because it is sorted. The three name columns use ZSTD
-- level 3, which saves about 2 more bytes per certificate for a little more
-- CPU when inserting. single_sans is computed when read.
-- fingerprint_sha256 and serial_number are random bytes that no codec can
-- shrink; they are about half of the table.
--
-- Display serial numbers with lower(hex(serial_number)) and search with
-- serial_number = unhex('...').

CREATE TABLE IF NOT EXISTS ctlogs.certs
(
    -- Identity ------------------------------------------------------------
    not_before         DateTime('UTC') CODEC(Delta, ZSTD(1)),
    serial_number      String CODEC(ZSTD(1)),          -- raw bytes
    not_after          DateTime('UTC') CODEC(ZSTD(1)),
    fingerprint_sha256 FixedString(32),                 -- raw SHA-256 of the copy kept

    -- One CT log entry holding this certificate, to fetch it in full ------
    ct_log_url   LowCardinality(String) CODEC(ZSTD(1)),
    ct_log_index UInt64 CODEC(ZSTD(1)),

    -- Issuer ----------------------------------------------------------------
    issuer_ki LowCardinality(String) CODEC(ZSTD(1)),               -- raw AuthorityKeyIdentifier bytes
    issuer_cn LowCardinality(String) CODEC(ZSTD(1)),
    ca_owner  LowCardinality(String) CODEC(ZSTD(1)),               -- CA owner from CCADB, or "unknown"

    -- Subject ---------------------------------------------------------------
    subject_cn    String CODEC(ZSTD(3)),
    subject_c     LowCardinality(String) CODEC(ZSTD(1)),
    subject_st    LowCardinality(String) CODEC(ZSTD(1)),
    subject_o     String CODEC(ZSTD(1)),
    -- The other subject attributes present: L, OU, street, postalCode,
    -- serialNumber. toJSONString(subject_extra) gives a JSON object.
    subject_extra Map(LowCardinality(String), String) CODEC(ZSTD(1)),

    -- Key / signature -------------------------------------------------------
    key_type LowCardinality(String) CODEC(ZSTD(1)),                -- RSA, ECDSA, DSA or Unknown
    key_size UInt16 CODEC(ZSTD(1)),                                -- 0 when unknown
    sig_alg  LowCardinality(String) CODEC(ZSTD(1)),

    -- Names -----------------------------------------------------------------
    san_identities Array(String) CODEC(ZSTD(3)),    -- DNS SANs, plus the CN when not among them
    reg_domains    Array(String) CODEC(ZSTD(3)),    -- registrable domains of san_identities
    san_count      UInt16 CODEC(ZSTD(1)),
    wildcard_sans  UInt16 CODEC(ZSTD(1)),
    single_sans    UInt16 ALIAS san_count - wildcard_sans,

    -- Classification --------------------------------------------------------
    cert_type       LowCardinality(String) CODEC(ZSTD(1)),         -- Single, Multi or Wildcard
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4) CODEC(ZSTD(1)),
    is_ca           Bool CODEC(ZSTD(1)),

    INDEX idx_not_after not_after TYPE minmax GRANULARITY 1,
    -- Let a filter on a less common CA skip granules. They cannot help for
    -- the largest CAs, which appear in every granule.
    INDEX idx_issuer_cn issuer_cn TYPE set(1000) GRANULARITY 1,
    INDEX idx_ca_owner  ca_owner  TYPE set(500)  GRANULARITY 1
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(not_after)
ORDER BY (not_before, serial_number)
SETTINGS
    storage_policy = 'default',
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

-- =============================================================================
-- Section 2: ctlogs.cert_fqdns - lookup by SAN name
-- =============================================================================
--
-- One row per name per certificate, lower-cased, with the labels reversed:
-- 'www.example.com' is stored as 'com.example.www' and '*.example.com' as
-- 'com.example.*'. A name is then an exact match, and a domain with all its
-- subdomains and wildcards is a prefix match, both read from the primary
-- index:
--
--   WHERE fqdn_rev = 'com.example'                        -- example.com itself
--   WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--                                                          -- and everything under it
--
-- The trailing dot stops 'com.examplefoo' matching. Copies of a certificate
-- give identical rows, which ReplacingMergeTree collapses.

CREATE TABLE IF NOT EXISTS ctlogs.cert_fqdns
(
    fqdn_rev      String CODEC(ZSTD(1)),
    not_before    DateTime('UTC') CODEC(ZSTD(1)),
    serial_number String CODEC(ZSTD(1)),
    na_date       Date CODEC(ZSTD(1))               -- toDate(not_after), for partitioning
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (fqdn_rev, not_before, serial_number)
SETTINGS
    storage_policy = 'default',
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_fqdns
TO ctlogs.cert_fqdns
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    -- arrayJoin gives one row per element, like an ARRAY JOIN clause.
    arrayStringConcat(arrayReverse(splitByChar('.', lower(arrayJoin(san_identities)))), '.') AS fqdn_rev,
    not_before,
    serial_number,
    toDate(not_after) AS na_date
FROM ctlogs.certs;

-- =============================================================================
-- Section 3: ctlogs.cert_reg_domains - lookup and counts by registrable domain
-- =============================================================================
--
-- One row per registrable domain per certificate (as certstream derived it
-- from the Public Suffix List), lower-cased and stored as written. A
-- certificate counts once per domain however many of its names fall under
-- it. issuer_cn and ca_owner are carried along, so counts per CA for a
-- domain, or the most popular domains of a CA, need no join.

CREATE TABLE IF NOT EXISTS ctlogs.cert_reg_domains
(
    reg_domain    String CODEC(ZSTD(1)),
    not_before    DateTime('UTC') CODEC(ZSTD(1)),
    serial_number String CODEC(ZSTD(1)),
    na_date       Date CODEC(ZSTD(1)),
    issuer_cn     LowCardinality(String) CODEC(ZSTD(1)),
    ca_owner      LowCardinality(String) CODEC(ZSTD(1))
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (reg_domain, not_before, serial_number)
SETTINGS
    storage_policy = 'default',
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_reg_domains
TO ctlogs.cert_reg_domains
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    lower(arrayJoin(reg_domains)) AS reg_domain,  -- one row per element
    not_before,
    serial_number,
    toDate(not_after) AS na_date,
    issuer_cn,
    ca_owner
FROM ctlogs.certs;

-- =============================================================================
-- Section 4: ctlogs.cert_orgs - lookup and counts by subject organisation
-- =============================================================================
--
-- Only certificates with an organisation, a small share of the total since
-- most are DV. Exact names come from the primary index; a substring search
-- (ILIKE '%acme%') scans this small table rather than certs. issuer_cn and
-- ca_owner are carried along, as in cert_reg_domains.

CREATE TABLE IF NOT EXISTS ctlogs.cert_orgs
(
    subject_o     String CODEC(ZSTD(1)),
    not_before    DateTime('UTC') CODEC(ZSTD(1)),
    serial_number String CODEC(ZSTD(1)),
    na_date       Date CODEC(ZSTD(1)),
    issuer_cn     LowCardinality(String) CODEC(ZSTD(1)),
    ca_owner      LowCardinality(String) CODEC(ZSTD(1))
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(na_date)
ORDER BY (subject_o, not_before, serial_number)
SETTINGS
    storage_policy = 'default',
    min_age_to_force_merge_seconds = 14400,
    min_age_to_force_merge_on_partition_only = 1;

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_orgs
TO ctlogs.cert_orgs
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    subject_o,
    not_before,
    serial_number,
    toDate(not_after) AS na_date,
    issuer_cn,
    ca_owner
FROM ctlogs.certs
WHERE subject_o != '';

-- =============================================================================
-- Section 5: ctlogs.cert_stats_daily - fast approximate counts per CA
-- =============================================================================
--
-- Distinct certificates per issue day, CA owner, issuing CA and validation
-- type. Counts per CA over any period come back in well under a second,
-- where an exact count over certs has to read every row in the period.
--
-- The count is uniqCombined(14) of serial_number, so copies of a
-- certificate count once even before certs has merged them (every copy
-- shares every column here). It is exact for small groups and within about
-- 1% for large ones, and each group's state is at most about 12 KB, so the
-- table grows with the number of CAs per day, not with certificates.
-- (Plain uniq is more precise but keeps up to 256 KB per group: in testing
-- it was 4.5 times the size and slower to query than an exact count.)
--
-- Not partitioned: it keeps the history after old certificates are
-- removed from the other tables (Section 7d). Read it
-- with uniqCombinedMerge(14)(certs). For other breakdowns (key type,
-- signature algorithm, ...) query certs, or add a column here; each extra
-- column multiplies the number of groups.

CREATE TABLE IF NOT EXISTS ctlogs.cert_stats_daily
(
    nb_date         Date CODEC(ZSTD(1)),
    ca_owner        LowCardinality(String) CODEC(ZSTD(1)),
    issuer_cn       LowCardinality(String) CODEC(ZSTD(1)),
    validation_type Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4) CODEC(ZSTD(1)),
    certs           AggregateFunction(uniqCombined(14), String)
)
ENGINE = AggregatingMergeTree
ORDER BY (nb_date, ca_owner, issuer_cn, validation_type)
SETTINGS storage_policy = 'default';

CREATE MATERIALIZED VIEW IF NOT EXISTS ctlogs.mv_cert_stats_daily
TO ctlogs.cert_stats_daily
DEFINER = CURRENT_USER SQL SECURITY DEFINER
AS
SELECT
    toDate(not_before) AS nb_date,
    ca_owner,
    issuer_cn,
    validation_type,
    uniqCombinedState(14)(serial_number) AS certs
FROM ctlogs.certs
GROUP BY nb_date, ca_owner, issuer_cn, validation_type;

-- =============================================================================
-- Section 6: example queries
-- =============================================================================
--
-- Lookups return each certificate once: the IN subquery finds the keys in
-- a lookup table, the primary index of certs reads only those rows, and
-- FINAL drops copies that have not merged yet. Copies never span partitions
-- here, so do_not_merge_across_partitions_select_final = 1 is safe and makes
-- FINAL cheaper; set it in the user's profile to avoid repeating it.
--
-- 6a. Certificates for one name, e.g. www.example.com. A certificate for
-- *.example.com also covers it; add OR fqdn_rev = 'com.example.*' to include
-- those.
--
--   SELECT not_before, not_after, lower(hex(serial_number)) AS serial,
--          issuer_cn, subject_cn, san_identities, ct_log_url, ct_log_index
--   FROM ctlogs.certs FINAL
--   WHERE (not_before, serial_number) IN (
--       SELECT not_before, serial_number FROM ctlogs.cert_fqdns
--       WHERE fqdn_rev = 'com.example.www'
--   )
--   ORDER BY not_before DESC
--   SETTINGS do_not_merge_across_partitions_select_final = 1;
--
-- 6b. Certificates for example.com and every name under it: as 6a with
--       WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--
--     The distinct names under it, with counts:
--
--   SELECT arrayStringConcat(arrayReverse(splitByChar('.', fqdn_rev)), '.') AS fqdn,
--          count() AS certs
--   FROM ctlogs.cert_fqdns FINAL
--   WHERE fqdn_rev = 'com.example' OR startsWith(fqdn_rev, 'com.example.')
--   GROUP BY fqdn_rev
--   ORDER BY certs DESC;
--
--     To reverse a name: arrayStringConcat(arrayReverse(splitByChar('.', 'www.example.com')), '.')
--
-- 6c. Certificates for a registrable domain: as 6a with
--       SELECT not_before, serial_number FROM ctlogs.cert_reg_domains WHERE reg_domain = 'example.com'
--
-- 6d. Certificates for an organisation: as 6a with
--       SELECT not_before, serial_number FROM ctlogs.cert_orgs WHERE subject_o = 'Acme Corporation'
--
--     Organisations matching a substring, with counts:
--
--   SELECT subject_o, count() AS certs
--   FROM ctlogs.cert_orgs FINAL
--   WHERE subject_o ILIKE '%acme%'
--   GROUP BY subject_o
--   ORDER BY certs DESC;
--
-- 6e. Counts for a domain per CA owner and issuing CA (no join needed):
--
--   SELECT ca_owner, issuer_cn, count() AS certs
--   FROM ctlogs.cert_reg_domains FINAL
--   WHERE reg_domain = 'example.com'
--   GROUP BY ca_owner, issuer_cn
--   ORDER BY certs DESC;
--
--     Per organisation for a domain (joins to certs for subject_o):
--
--   SELECT subject_o, count() AS certs
--   FROM ctlogs.certs FINAL
--   WHERE (not_before, serial_number) IN (
--       SELECT not_before, serial_number FROM ctlogs.cert_reg_domains WHERE reg_domain = 'example.com')
--   GROUP BY subject_o
--   ORDER BY certs DESC
--   SETTINGS do_not_merge_across_partitions_select_final = 1;
--
-- 6f. Counts for a CA per organisation, and its most common domains:
--
--   SELECT subject_o, count() AS certs
--   FROM ctlogs.cert_orgs FINAL
--   WHERE ca_owner = 'DigiCert'
--   GROUP BY subject_o
--   ORDER BY certs DESC
--   LIMIT 50
--   SETTINGS do_not_merge_across_partitions_select_final = 1;
--
--   SELECT reg_domain, count() AS certs                   -- add FINAL for exact counts
--   FROM ctlogs.cert_reg_domains
--   WHERE ca_owner = 'DigiCert'
--   GROUP BY reg_domain
--   ORDER BY certs DESC
--   LIMIT 50;
--
-- 6g. Certificates per CA owner and issuing CA. Fast and approximate (within
-- about 1%) from the stats table:
--
--   SELECT ca_owner, issuer_cn, uniqCombinedMerge(14)(certs) AS certs
--   FROM ctlogs.cert_stats_daily
--   WHERE nb_date >= today() - 30
--   GROUP BY ca_owner, issuer_cn
--   ORDER BY certs DESC
--   LIMIT 20;
--
--     Exact, slower, from certs:
--
--   SELECT ca_owner, issuer_cn, count() AS certs
--   FROM ctlogs.certs FINAL
--   WHERE not_before >= today() - 30
--   GROUP BY ca_owner, issuer_cn
--   ORDER BY certs DESC
--   LIMIT 20
--   SETTINGS do_not_merge_across_partitions_select_final = 1;
--
-- 6h. Certificates issued, or expiring, in a date range. Issued reads only
-- that range of the primary key; expiring reads only the matching monthly
-- partitions and uses the not_after minmax index within them.
--
--   SELECT count() FROM ctlogs.certs FINAL
--   WHERE not_before >= '2026-12-01' AND not_before < '2026-12-02'
--   SETTINGS do_not_merge_across_partitions_select_final = 1;
--
--   SELECT count() FROM ctlogs.certs FINAL
--   WHERE not_after >= '2027-01-01' AND not_after < '2027-01-08'
--   SETTINGS do_not_merge_across_partitions_select_final = 1;

-- =============================================================================
-- Section 7: operations
-- =============================================================================
--
-- 7a. Refilling a lookup or stats table from certs, e.g. after adding one
-- later (a view only sees rows inserted after it exists). Do it one
-- partition at a time on a large table by adding
-- WHERE toYYYYMM(not_after) = 202701.
--
--   INSERT INTO ctlogs.cert_fqdns
--   SELECT arrayStringConcat(arrayReverse(splitByChar('.', lower(arrayJoin(san_identities)))), '.'),
--          not_before, serial_number, toDate(not_after)
--   FROM ctlogs.certs;
--
--   INSERT INTO ctlogs.cert_reg_domains
--   SELECT lower(arrayJoin(reg_domains)), not_before, serial_number, toDate(not_after), issuer_cn, ca_owner
--   FROM ctlogs.certs;
--
--   INSERT INTO ctlogs.cert_orgs
--   SELECT subject_o, not_before, serial_number, toDate(not_after), issuer_cn, ca_owner
--   FROM ctlogs.certs WHERE subject_o != '';
--
--   INSERT INTO ctlogs.cert_stats_daily
--   SELECT toDate(not_before) AS nb_date, ca_owner, issuer_cn, validation_type,
--          uniqCombinedState(14)(serial_number)
--   FROM ctlogs.certs
--   GROUP BY nb_date, ca_owner, issuer_cn, validation_type;
--
-- 7b. Storage per table and column:
--
--   SELECT table, formatReadableSize(sum(data_compressed_bytes)) AS size, sum(rows) AS rows
--   FROM system.parts WHERE database = 'ctlogs' AND active
--   GROUP BY table ORDER BY sum(data_compressed_bytes) DESC;
--
--   SELECT name, formatReadableSize(data_compressed_bytes) AS size,
--          round(data_uncompressed_bytes / data_compressed_bytes, 1) AS ratio
--   FROM system.columns WHERE database = 'ctlogs' AND table = 'certs'
--   ORDER BY data_compressed_bytes DESC;
--
-- 7c. Merge progress: parts per partition, and how many rows for recent
-- certificates are still unmerged copies.
--
--   SELECT table, partition, count() AS parts, sum(rows) AS rows
--   FROM system.parts WHERE database = 'ctlogs' AND active
--   GROUP BY table, partition ORDER BY table, partition;
--
--   SELECT count() AS rows, uniqExact(serial_number) AS certs
--   FROM ctlogs.certs WHERE not_before >= now() - INTERVAL 1 DAY;
--
-- 7d. Removing certificates expired more than 200 days ago. Nothing does
-- this automatically. Each month's certificates are in their own partition
-- of certs, cert_fqdns, cert_reg_domains and cert_orgs (named YYYYMM after
-- the expiry month), so removal drops whole partitions: it deletes files,
-- takes seconds and needs no merge. A month is dropped only once its last
-- day is more than 200 days ago, so no certificate goes before it has been
-- expired for 200 days, and some stay up to a month longer.
-- cert_stats_daily is left alone.
--
-- ALTER TABLE ... DROP PARTITION takes a literal partition name, so this
-- query writes the statements; change 200 to keep more or less. Review the
-- list, then run it:
--
--   SELECT DISTINCT concat('ALTER TABLE ctlogs.', table, ' DROP PARTITION ', partition_id,
--                          ' SETTINGS max_partition_size_to_drop = 0;') AS stmt
--   FROM system.parts
--   WHERE database = 'ctlogs' AND active
--     AND table IN ('certs', 'cert_fqdns', 'cert_reg_domains', 'cert_orgs')
--     AND toLastDayOfMonth(toDate(concat(substring(partition_id, 1, 4), '-', substring(partition_id, 5, 2), '-01')))
--         < today() - INTERVAL 200 DAY
--   ORDER BY stmt;
--
-- Or generate and run them in one step from a shell:
--
--   clickhouse-client --query "<the query above> FORMAT TSVRaw" | clickhouse-client --multiquery
--
-- max_partition_size_to_drop = 0 lifts ClickHouse's default refusal to drop
-- a partition larger than 50 GB.
--
-- To remove at an exact cut-off instead of whole months, use a lightweight
-- delete, which is much slower and leaves the space to be reclaimed by later
-- merges; the lookup tables need the same with na_date:
--
--   DELETE FROM ctlogs.certs WHERE not_after < now() - INTERVAL 200 DAY;
--   DELETE FROM ctlogs.cert_fqdns WHERE na_date < today() - INTERVAL 200 DAY;
--   DELETE FROM ctlogs.cert_reg_domains WHERE na_date < today() - INTERVAL 200 DAY;
--   DELETE FROM ctlogs.cert_orgs WHERE na_date < today() - INTERVAL 200 DAY;
--
-- 7e. Removing backfilled certificates. certstream-backfill marks its rows
-- with ct_log_url = 'crt.sh' (its -backfill-url). Remove their lookup rows
-- first, while certs still identifies them, then the rows themselves. FINAL
-- makes sure only certificates whose surviving row is the backfill's are
-- taken: where the loader has stored the same certificate since, its row
-- wins and its lookup rows stay. Lightweight deletes hide the rows at once
-- and free the space as parts merge; on a large table run each statement
-- per partition by adding AND toYYYYMM(not_after) = 202701 to the
-- subqueries and the last statement.
--
--   DELETE FROM ctlogs.cert_fqdns WHERE (not_before, serial_number) IN
--       (SELECT not_before, serial_number FROM ctlogs.certs FINAL WHERE ct_log_url = 'crt.sh');
--   DELETE FROM ctlogs.cert_reg_domains WHERE (not_before, serial_number) IN
--       (SELECT not_before, serial_number FROM ctlogs.certs FINAL WHERE ct_log_url = 'crt.sh');
--   DELETE FROM ctlogs.cert_orgs WHERE (not_before, serial_number) IN
--       (SELECT not_before, serial_number FROM ctlogs.certs FINAL WHERE ct_log_url = 'crt.sh');
--   DELETE FROM ctlogs.certs WHERE ct_log_url = 'crt.sh';
--
-- cert_stats_daily keeps counting backfilled certificates: its counts are
-- of distinct serial numbers, so a certificate imported again later is not
-- counted twice.
