package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const chunkSize = 1 << 20

// Bound staging independently of the number of clients. Staged bytes are
// private to the random upload ID and never visible as artifact revisions.
type uploads struct {
	mu       sync.Mutex
	pending  map[string]*upload
	reserved int
}
type upload struct {
	data    []byte
	expires time.Time
}
type chunk struct {
	ID      string `json:"upload_id,omitempty" jsonschema:"Omit on the first chunk. Then use the returned upload_id."`
	Total   int    `json:"total_bytes" jsonschema:"Total decoded file size in bytes, at most 50 MiB."`
	Offset  int    `json:"offset" jsonschema:"Decoded byte offset, starting at zero. Use next_offset for subsequent chunks."`
	Content string `json:"content" jsonschema:"Base64 of this chunk, up to 1 MiB decoded. Encode each chunk separately."`
}
type progress struct {
	ID   string `json:"upload_id"`
	Next int    `json:"next_offset"`
}

func (u *uploads) prune() {
	for id, v := range u.pending {
		if time.Now().After(v.expires) {
			u.remove(id)
		}
	}
}

func (u *uploads) remove(id string) {
	u.reserved -= cap(u.pending[id].data)
	delete(u.pending, id)
}

func (u *uploads) appendChunk(c chunk) (progress, error) {
	var zero progress
	if c.Total < 1 || c.Total > maxSize || len(c.Content) > base64.StdEncoding.EncodedLen(chunkSize) {
		return zero, errors.New("invalid file or chunk size")
	}
	b, err := base64.StdEncoding.DecodeString(c.Content)
	if err != nil || len(b) == 0 || len(b) > chunkSize || c.Offset < 0 || c.Offset > c.Total-len(b) {
		return zero, errors.New("invalid base64 chunk or offset")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.prune()
	if c.ID == "" {
		if c.Offset != 0 {
			return zero, errors.New("first offset must be zero")
		}
		if u.reserved+c.Total > maxSize || len(u.pending) >= 32 {
			return zero, errors.New("upload staging full, finish another upload or retry after expiry")
		}
		if u.pending == nil {
			u.pending = make(map[string]*upload)
		}
		c.ID = rand.Text()
		u.pending[c.ID] = &upload{data: make([]byte, 0, c.Total)}
		u.reserved += c.Total
	}
	v := u.pending[c.ID]
	if v == nil || cap(v.data) != c.Total || len(v.data) != c.Offset {
		return zero, errors.New("unknown upload or mismatched total_bytes or offset")
	}
	v.data = append(v.data, b...)
	v.expires = time.Now().Add(15 * time.Minute)
	return progress{c.ID, len(v.data)}, nil
}

func (u *uploads) complete(id string) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.prune()
	v := u.pending[id]
	if v == nil || len(v.data) != cap(v.data) {
		return nil, errors.New("unknown, expired or incomplete upload")
	}
	return v.data, nil
}

func (u *uploads) finish(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending[id] != nil {
		u.remove(id)
	}
}
