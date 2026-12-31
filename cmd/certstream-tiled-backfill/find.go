package main

import (
	"context"
	"fmt"
	"time"

	"filippo.io/sunlight"
	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// tileReader reads data tiles to locate entries by time. These reads are
// not verified against the tree; the entries loaded later are.
type tileReader struct {
	tr    torchwood.TileReader
	treeN int64
	cache map[int64][]*sunlight.LogEntry
	reads int
}

func newTileReader(tr torchwood.TileReader, treeN int64) *tileReader {
	return &tileReader{tr: tr, treeN: treeN, cache: map[int64][]*sunlight.LogEntry{}}
}

// tile returns the entries of data tile n.
func (r *tileReader) tile(ctx context.Context, n int64) ([]*sunlight.LogEntry, error) {
	if e, ok := r.cache[n]; ok {
		return e, nil
	}

	w := min(sunlight.TileWidth, r.treeN-n*sunlight.TileWidth)
	t := tlog.Tile{H: sunlight.TileHeight, L: -1, N: n, W: int(w)}

	data, err := r.tr.ReadTiles(ctx, []tlog.Tile{t})
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", sunlight.TilePath(t), err)
	}

	r.reads++

	var out []*sunlight.LogEntry

	rest := data[0]
	for len(rest) > 0 {
		var e *sunlight.LogEntry

		e, rest, err = sunlight.ReadTileLeaf(rest)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", sunlight.TilePath(t), err)
		}

		out = append(out, e)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%s is empty", sunlight.TilePath(t))
	}

	r.cache[n] = out

	return out, nil
}

// indexAtTime returns the index of the first entry logged at or after t, or
// the tree size if none was. It binary-searches the data tiles by their first
// entry's timestamp, so it reads about log2(tiles) + 1 tiles.
//
// Timestamps in a static CT log rise with the index, give or take the few
// seconds between accepting a certificate and sequencing it, so the result
// can be off by entries logged within that time; the caller widens the
// range by a margin and checks each entry's timestamp.
func (r *tileReader) indexAtTime(ctx context.Context, t time.Time) (int64, error) {
	if r.treeN == 0 {
		return 0, nil
	}

	target := t.UnixMilli()
	tiles := (r.treeN + sunlight.TileWidth - 1) / sunlight.TileWidth

	// The first tile whose first entry is at or after target.
	lo, hi := int64(0), tiles
	for lo < hi {
		mid := lo + (hi-lo)/2

		entries, err := r.tile(ctx, mid)
		if err != nil {
			return 0, err
		}

		if entries[0].Timestamp >= target {
			hi = mid
		} else {
			lo = mid + 1
		}
	}

	if lo == 0 {
		return 0, nil
	}

	// The answer is in the tile before, or at the start of this one.
	entries, err := r.tile(ctx, lo-1)
	if err != nil {
		return 0, err
	}

	for _, e := range entries {
		if e.Timestamp >= target {
			return e.LeafIndex, nil
		}
	}

	return min(lo*sunlight.TileWidth, r.treeN), nil
}
