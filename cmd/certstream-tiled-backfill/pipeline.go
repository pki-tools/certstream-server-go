package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// counters are the run's totals, for progress lines and the summary.
type counters struct {
	read, outOfPeriod, parseErrors, rejected, ignored, duplicates atomic.Int64
	inserted, inserts                                             atomic.Int64
}

// chunk is a run of consecutive entries from one log, parsed into rows.
type chunk struct {
	log  *logRun
	seq  int
	end  int64 // the index after the chunk's last entry
	rows []chcerts.Row
	keys []uint64 // duplicate-filter keys of rows, to forget if the insert fails
}

// insertFunc sends one RowBinary body of rows rows to ClickHouse.
type insertFunc func(ctx context.Context, body []byte, rows int) error

// pipeline batches chunks from every log into large inserts. Readers block
// when inserts fall behind, so nothing is dropped; a log's progress is
// recorded only once all its earlier chunks are in ClickHouse.
type pipeline struct {
	insert    insertFunc
	batchRows int
	flush     time.Duration
	dd        *chcerts.Dedup
	c         *counters

	in   chan *chunk
	jobs chan *insertJob
	wg   sync.WaitGroup

	failOnce sync.Once
	failed   chan struct{}
	err      error
}

type insertJob struct {
	body   []byte
	rows   int
	keys   []uint64
	chunks []*chunk
}

func newPipeline(insert insertFunc, batchRows int, flush time.Duration, inserters int, dd *chcerts.Dedup, c *counters) *pipeline {
	p := &pipeline{
		insert:    insert,
		batchRows: batchRows,
		flush:     flush,
		dd:        dd,
		c:         c,
		in:        make(chan *chunk, 2*inserters),
		jobs:      make(chan *insertJob, inserters),
		failed:    make(chan struct{}),
	}

	p.wg.Add(1)

	go p.batch()

	for range inserters {
		p.wg.Add(1)

		go p.run()
	}

	return p
}

// send hands a chunk to the pipeline, waiting while it is busy. It returns
// false once the pipeline has failed or ctx is done.
func (p *pipeline) send(ctx context.Context, c *chunk) bool {
	select {
	case p.in <- c:
		return true
	case <-p.failed:
		return false
	case <-ctx.Done():
		return false
	}
}

// close flushes what is queued and waits for the inserts to finish.
func (p *pipeline) close() error {
	close(p.in)
	p.wg.Wait()

	return p.err
}

func (p *pipeline) fail(err error) {
	p.failOnce.Do(func() {
		p.err = err
		close(p.failed)
	})
}

// batch collects chunks into bodies of about batchRows rows.
func (p *pipeline) batch() {
	defer p.wg.Done()
	defer close(p.jobs)

	hdr := chcerts.Header()

	var job *insertJob

	reset := func() {
		job = &insertJob{body: append(make([]byte, 0, 1<<20), hdr...)}
	}
	reset()

	dispatch := func() {
		if len(job.chunks) == 0 {
			return
		}

		if job.rows == 0 {
			// Only filtered entries: nothing to insert, but progress to record.
			for _, c := range job.chunks {
				c.log.chunkDone(c.seq, c.end)
			}
		} else {
			p.jobs <- job
		}

		reset()
	}

	ticker := time.NewTicker(p.flush)
	defer ticker.Stop()

	for {
		select {
		case c, ok := <-p.in:
			if !ok {
				dispatch()
				return
			}

			for i := range c.rows {
				job.body = chcerts.AppendRow(job.body, &c.rows[i])
			}

			job.rows += len(c.rows)
			job.keys = append(job.keys, c.keys...)
			c.rows, c.keys = nil, nil
			job.chunks = append(job.chunks, c)

			if job.rows >= p.batchRows {
				dispatch()
			}
		case <-ticker.C:
			dispatch()
		}
	}
}

// run performs inserts. The insert is not tied to a cancelled run, so rows
// already batched are written before the program stops.
func (p *pipeline) run() {
	defer p.wg.Done()

	for job := range p.jobs {
		select {
		case <-p.failed:
			p.dd.Forget(job.keys)
			continue
		default:
		}

		if err := p.insert(context.Background(), job.body, job.rows); err != nil {
			p.dd.Forget(job.keys)
			p.fail(fmt.Errorf("insert of %d rows failed: %w", job.rows, err))
			log.Printf("ERROR: %v", p.err)

			continue
		}

		p.c.inserted.Add(int64(job.rows))
		p.c.inserts.Add(1)

		for _, c := range job.chunks {
			c.log.chunkDone(c.seq, c.end)
		}
	}
}
