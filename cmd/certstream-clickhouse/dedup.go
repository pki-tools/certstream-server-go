package main

import (
	"hash/maphash"
	"sync"
)

// dedup drops certificates whose serial number was seen recently. Each
// certificate normally reaches certstream several times: as a precertificate
// and often as a final certificate, each logged in two or more CT logs,
// mostly within minutes of one another. The table keeps one row per serial
// number anyway, but every copy sent is a row stored until a merge removes
// it, counted by plain count() until then, and work for the views. Dropping
// repeats here removes most of them before they are inserted.
//
// It holds two generations of hashed serial numbers, each up to half the
// configured size. When the current one fills, it becomes the previous one
// and the old previous one is discarded, so memory stays bounded (about 40
// bytes per entry) while the most recent serial numbers are always kept.
// A copy arriving after its serial number has been discarded is inserted
// and collapses in ClickHouse as before.
type dedup struct {
	mu        sync.Mutex
	seed      maphash.Seed
	cur, prev map[uint64]struct{}
	genSize   int
}

// newDedup returns a filter remembering up to size serial numbers, or nil
// (which never drops anything) when size is 0 or less.
func newDedup(size int) *dedup {
	if size <= 0 {
		return nil
	}

	genSize := max(1, size/2)

	return &dedup{
		seed:    maphash.MakeSeed(),
		cur:     make(map[uint64]struct{}, genSize),
		prev:    map[uint64]struct{}{},
		genSize: genSize,
	}
}

// seen reports whether r's serial number was seen recently, and records it
// if not. It sets r.key for forget.
func (d *dedup) seen(r *row) bool {
	if d == nil {
		return false
	}

	r.key = maphash.Bytes(d.seed, r.SerialNumber)

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, ok := d.cur[r.key]; ok {
		return true
	}

	if _, ok := d.prev[r.key]; ok {
		return true
	}

	d.cur[r.key] = struct{}{}
	if len(d.cur) >= d.genSize {
		d.prev = d.cur
		d.cur = make(map[uint64]struct{}, d.genSize)
	}

	return false
}

// forget removes serial numbers whose insert failed, so that a later copy
// of those certificates is inserted instead of dropped.
func (d *dedup) forget(keys []uint64) {
	if d == nil {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	for _, k := range keys {
		delete(d.cur, k)
		delete(d.prev, k)
	}
}

// size returns the number of serial numbers remembered.
func (d *dedup) size() int {
	if d == nil {
		return 0
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	return len(d.cur) + len(d.prev)
}
