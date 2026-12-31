package chcerts

import (
	"hash/maphash"
	"sync"
)

// Dedup drops certificates whose serial number was seen recently. Each
// certificate normally reaches a loader several times: as a precertificate
// and often as a final certificate, each logged in two or more CT logs,
// mostly within minutes of one another. The table keeps one row per serial
// number anyway, but every copy sent is a row stored until a merge removes
// it, counted by plain count() until then, and work for the views. Dropping
// repeats before inserting removes most of them.
//
// It holds two generations of hashed serial numbers, each up to half the
// configured size. When the current one fills, it becomes the previous one
// and the old previous one is discarded, so memory stays bounded (about 40
// bytes per entry) while the most recent serial numbers are always kept.
// A copy arriving after its serial number has been discarded is inserted
// and collapses in ClickHouse as before.
//
// A nil *Dedup never drops anything.
type Dedup struct {
	mu        sync.Mutex
	seed      maphash.Seed
	cur, prev map[uint64]struct{}
	genSize   int
}

// NewDedup returns a filter remembering up to size serial numbers, or nil
// (which never drops anything) when size is 0 or less.
func NewDedup(size int) *Dedup {
	if size <= 0 {
		return nil
	}

	genSize := max(1, size/2)

	return &Dedup{
		seed:    maphash.MakeSeed(),
		cur:     make(map[uint64]struct{}, genSize),
		prev:    map[uint64]struct{}{},
		genSize: genSize,
	}
}

// Seen reports whether serial was seen recently, and records it if not. key
// identifies it for Forget.
func (d *Dedup) Seen(serial []byte) (key uint64, seen bool) {
	if d == nil {
		return 0, false
	}

	key = maphash.Bytes(d.seed, serial)

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, ok := d.cur[key]; ok {
		return key, true
	}

	if _, ok := d.prev[key]; ok {
		return key, true
	}

	d.cur[key] = struct{}{}
	if len(d.cur) >= d.genSize {
		d.prev = d.cur
		d.cur = make(map[uint64]struct{}, d.genSize)
	}

	return key, false
}

// Forget removes serial numbers whose insert failed, so that a later copy
// of those certificates is inserted instead of dropped.
func (d *Dedup) Forget(keys []uint64) {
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

// Size returns the number of serial numbers remembered.
func (d *Dedup) Size() int {
	if d == nil {
		return 0
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	return len(d.cur) + len(d.prev)
}
