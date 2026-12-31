package main

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// state records how far each log has been loaded, so that running the same
// command again resumes rather than starting over. An entry is keyed by the
// log and the range asked for, so a different period starts afresh.
type state struct {
	path string

	mu    sync.Mutex
	Logs  map[string]*logState `json:"logs"`
	dirty bool
}

type logState struct {
	Log     string    `json:"log"`
	Range   string    `json:"range"`
	Start   int64     `json:"start"`
	End     int64     `json:"end"`
	Next    int64     `json:"next"` // every entry before this is in ClickHouse
	Done    bool      `json:"done"`
	Updated time.Time `json:"updated"`
}

func loadState(path string) (*state, error) {
	s := &state{path: path, Logs: map[string]*logState{}}
	if path == "" {
		return s, nil
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}

	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}

	if s.Logs == nil {
		s.Logs = map[string]*logState{}
	}

	return s, nil
}

func (s *state) get(key string) (logState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ls, ok := s.Logs[key]
	if !ok {
		return logState{}, false
	}

	return *ls, true
}

func (s *state) set(key string, ls logState) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ls.Updated = time.Now().UTC()
	s.Logs[key] = &ls
	s.dirty = true
}

// save writes the state if it changed, replacing the file atomically.
func (s *state) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.dirty || s.path == "" {
		return nil
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}

	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}

	s.dirty = false

	return nil
}
