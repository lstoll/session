package session

import (
	"context"
	"sync"
	"time"
)

// Item is one result from [Store.Get].
type Item struct {
	Value     []byte
	ExpiresAt time.Time
	Found     bool
}

// Store persists server-side session records.
//
// Each operation must be atomic for each key it touches, across all processes
// sharing the store. Implementations must be safe for concurrent use, must
// not retain value slices passed in, and must return value slices the caller
// may modify. Operations on several keys need not be atomic as a group.
//
// # Expiry
//
// A store may delete a record any time after its expiresAt, but must not
// evict it before. Caches that evict under memory pressure (such as memcached
// or Redis with an eviction maxmemory-policy) are unsuitable because early
// eviction of a device-binding record would silently unbind a session.
//
// Get need not hide records past expiresAt (the library checks Item.ExpiresAt
// and CreatedAt + MaxLifetime), but Add, Replace, Touch, and Delete must
// treat expired-but-unswept records as absent.
//
// # Keys
//
// Keys a session uses share a prefix of the form "s:{<id hash>}:". The braces
// place a session's keys in one Redis Cluster hash slot so multi-key Get
// works there. Other stores can treat keys as opaque strings.
type Store interface {
	// Get returns one Item per key, in the same order. Stores that can batch
	// several keys in one round trip should do so.
	Get(ctx context.Context, keys ...string) ([]Item, error)

	// Add inserts value only when key has no unexpired record. It reports
	// whether the record was added.
	Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (added bool, err error)

	// Replace updates value and expiresAt only when key has an unexpired
	// record. It never creates a record. It reports whether the record was
	// replaced.
	Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (replaced bool, err error)

	// Touch updates expiresAt without modifying value, only when key has an
	// unexpired record. It reports whether the record was touched.
	Touch(ctx context.Context, key string, expiresAt time.Time) (touched bool, err error)

	// Delete removes the records for keys and returns how many unexpired
	// records were deleted. Missing keys are not an error.
	Delete(ctx context.Context, keys ...string) (deleted int, err error)
}

type memEntry struct {
	value     []byte
	expiresAt time.Time
}

type memoryStore struct {
	mu    sync.Mutex
	items map[string]memEntry
	now   func() time.Time
}

// NewMemoryStore returns an in-process [Store] intended for tests and
// single-process development. Records are lost when the process exits.
func NewMemoryStore() Store {
	return newMemoryStore(time.Now)
}

func newMemoryStore(now func() time.Time) *memoryStore {
	if now == nil {
		now = time.Now
	}
	return &memoryStore{
		items: make(map[string]memEntry),
		now:   now,
	}
}

func (m *memoryStore) isExpired(e memEntry, now time.Time) bool {
	return !e.expiresAt.IsZero() && !now.Before(e.expiresAt)
}

func (m *memoryStore) Get(ctx context.Context, keys ...string) ([]Item, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	res := make([]Item, len(keys))
	for i, k := range keys {
		e, ok := m.items[k]
		if !ok || m.isExpired(e, now) {
			continue
		}
		val := make([]byte, len(e.value))
		copy(val, e.value)
		res[i] = Item{
			Value:     val,
			ExpiresAt: e.expiresAt,
			Found:     true,
		}
	}
	return res, nil
}

func (m *memoryStore) Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if e, ok := m.items[key]; ok && !m.isExpired(e, now) {
		return false, nil
	}
	val := make([]byte, len(value))
	copy(val, value)
	m.items[key] = memEntry{value: val, expiresAt: expiresAt}
	return true, nil
}

func (m *memoryStore) Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	e, ok := m.items[key]
	if !ok || m.isExpired(e, now) {
		if ok {
			delete(m.items, key)
		}
		return false, nil
	}
	val := make([]byte, len(value))
	copy(val, value)
	m.items[key] = memEntry{value: val, expiresAt: expiresAt}
	return true, nil
}

func (m *memoryStore) Touch(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	e, ok := m.items[key]
	if !ok || m.isExpired(e, now) {
		if ok {
			delete(m.items, key)
		}
		return false, nil
	}
	e.expiresAt = expiresAt
	m.items[key] = e
	return true, nil
}

func (m *memoryStore) Delete(ctx context.Context, keys ...string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	deleted := 0
	for _, k := range keys {
		e, ok := m.items[k]
		if !ok {
			continue
		}
		if !m.isExpired(e, now) {
			deleted++
		}
		delete(m.items, k)
	}
	return deleted, nil
}
