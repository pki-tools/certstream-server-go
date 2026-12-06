package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// existing finds certificates the table already holds from another source
// (a ct_log_url other than the backfill's), so that the backfill does not
// replace them. ReplacingMergeTree keeps whichever copy of a certificate
// was inserted last; without this check a backfill row would win over the
// complete row certstream-clickhouse stored before it, and deleting the
// backfill later would lose the certificate. Rows the loader inserts after
// the backfill win on their own.
//
// Only rows issued on or after the earliest not_before of those other rows
// can overlap, so only they are checked. That bound is taken once, at start.
type existing struct {
	ch     *chcerts.Client
	table  string
	marker string // the backfill's ct_log_url
	from   int64  // check rows with NotBefore >= from
	off    bool
}

const existingChunk = 5000

func newExisting(ctx context.Context, ch *chcerts.Client, table, marker string) (*existing, error) {
	e := &existing{ch: ch, table: table, marker: marker}

	q := fmt.Sprintf("SELECT count(), toUnixTimestamp(min(not_before)) FROM %s WHERE ct_log_url != %s FORMAT TSV",
		table, quote(marker))

	out, err := ch.Query(ctx, q, nil)
	if err != nil {
		return nil, fmt.Errorf("finding rows from other sources: %w", err)
	}

	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return nil, fmt.Errorf("finding rows from other sources: unexpected reply %q", out)
	}

	n, _ := strconv.ParseInt(fields[0], 10, 64)
	e.from, _ = strconv.ParseInt(fields[1], 10, 64)

	if n == 0 {
		e.off = true

		log.Printf("no rows from other sources in %s; nothing to skip", table)
	} else {
		log.Printf("%d rows from other sources in %s; checking backfill rows issued from %s on",
			n, table, time.Unix(e.from, 0).UTC().Format(time.DateTime))
	}

	return e, nil
}

// filter returns rows without those already held from another source, and
// how many it removed.
func (e *existing) filter(ctx context.Context, rows []chcerts.Row) ([]chcerts.Row, int, error) {
	if e == nil || e.off {
		return rows, 0, nil
	}

	var cand []int

	for i := range rows {
		if rows[i].NotBefore >= e.from {
			cand = append(cand, i)
		}
	}

	if len(cand) == 0 {
		return rows, 0, nil
	}

	found := map[string]bool{}

	for start := 0; start < len(cand); start += existingChunk {
		chunk := cand[start:min(start+existingChunk, len(cand))]
		if err := e.lookup(ctx, rows, chunk, found); err != nil {
			return nil, 0, err
		}
	}

	if len(found) == 0 {
		return rows, 0, nil
	}

	kept := rows[:0]

	for _, r := range rows {
		if !found[key(r.NotBefore, r.SerialNumber)] {
			kept = append(kept, r)
		}
	}

	return kept, len(rows) - len(kept), nil
}

func (e *existing) lookup(ctx context.Context, rows []chcerts.Row, idx []int, found map[string]bool) error {
	var b strings.Builder

	lo, hi := rows[idx[0]].NotBefore, rows[idx[0]].NotBefore

	for i, j := range idx {
		if i > 0 {
			b.WriteByte(',')
		}

		r := &rows[j]
		lo, hi = min(lo, r.NotBefore), max(hi, r.NotBefore)
		fmt.Fprintf(&b, "(toDateTime(%d, 'UTC'), unhex('%s'))", r.NotBefore, hex.EncodeToString(r.SerialNumber))
	}

	// The not_before range lets ClickHouse use the primary key before
	// testing the IN list.
	q := fmt.Sprintf("SELECT toUnixTimestamp(not_before), hex(serial_number) FROM %s "+
		"WHERE not_before BETWEEN toDateTime(%d, 'UTC') AND toDateTime(%d, 'UTC') AND ct_log_url != %s "+
		"AND (not_before, serial_number) IN (%s) FORMAT TSV",
		e.table, lo, hi, quote(e.marker), b.String())

	out, err := e.ch.Query(ctx, q, nil)
	if err != nil {
		return fmt.Errorf("checking for existing rows: %w", err)
	}

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		ts, serial, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}

		t, _ := strconv.ParseInt(ts, 10, 64)
		s, _ := hex.DecodeString(serial)
		found[key(t, s)] = true
	}

	return nil
}

func key(notBefore int64, serial []byte) string {
	return strconv.FormatInt(notBefore, 10) + "/" + string(serial)
}

// quote returns s as a ClickHouse string literal.
func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}
