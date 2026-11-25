package valkeystore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"
	"lds.li/session"
)

// Store is a [session.Store] backed by Valkey (or Redis).
type Store struct {
	client valkey.Client
	prefix string
	now    func() time.Time
}

var _ session.Store = (*Store)(nil)

// Opts configures a [Store].
type Opts struct {
	// KeyPrefix is prepended to every key stored in Valkey. Optional.
	KeyPrefix string
	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// New creates a Valkey-backed [session.Store] using client.
//
// Valkey/Redis should be configured with "maxmemory-policy noeviction" when
// used with DBSC so binding records are not evicted before their expiry.
func New(client valkey.Client, opts *Opts) (*Store, error) {
	if client == nil {
		return nil, errors.New("valkeystore: client is required")
	}
	now := time.Now
	var prefix string
	if opts != nil {
		prefix = opts.KeyPrefix
		if opts.Now != nil {
			now = opts.Now
		}
	}
	return &Store{
		client: client,
		prefix: prefix,
		now:    now,
	}, nil
}

func (s *Store) key(k string) string {
	if s.prefix == "" {
		return k
	}
	return s.prefix + k
}

// Get returns one [session.Item] per key in the same order using a single
// pipelined round trip of GET + PTTL commands.
func (s *Store) Get(ctx context.Context, keys ...string) ([]session.Item, error) {
	if len(keys) == 0 {
		return nil, nil
	}

	cmds := make(valkey.Commands, 0, 2*len(keys))
	for _, k := range keys {
		pk := s.key(k)
		cmds = append(cmds,
			s.client.B().Get().Key(pk).Build(),
			s.client.B().Pttl().Key(pk).Build(),
		)
	}

	now := s.now().UTC()
	resps := s.client.DoMulti(ctx, cmds...)
	items := make([]session.Item, len(keys))
	for i := range keys {
		val, err := resps[2*i].AsBytes()
		if valkey.IsValkeyNil(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("valkeystore: getting %s: %w", keys[i], err)
		}

		ttlMs, err := resps[2*i+1].AsInt64()
		if err != nil {
			return nil, fmt.Errorf("valkeystore: pttl %s: %w", keys[i], err)
		}
		if ttlMs == -2 {
			continue
		}

		var exp time.Time
		if ttlMs > 0 {
			exp = now.Add(time.Duration(ttlMs) * time.Millisecond)
		}
		cp := make([]byte, len(val))
		copy(cp, val)
		items[i] = session.Item{
			Value:     cp,
			ExpiresAt: exp,
			Found:     true,
		}
	}
	return items, nil
}

// Add inserts value only when key has no unexpired record.
func (s *Store) Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	cmd := s.client.B().Set().Key(s.key(key)).Value(valkey.BinaryString(value)).Nx().Pxat(expiresAt).Build()
	err := s.client.Do(ctx, cmd).Error()
	if valkey.IsValkeyNil(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("valkeystore: adding %s: %w", key, err)
	}
	return true, nil
}

// Replace updates value and expiresAt only when key has an unexpired record.
func (s *Store) Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	cmd := s.client.B().Set().Key(s.key(key)).Value(valkey.BinaryString(value)).Xx().Pxat(expiresAt).Build()
	err := s.client.Do(ctx, cmd).Error()
	if valkey.IsValkeyNil(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("valkeystore: replacing %s: %w", key, err)
	}
	return true, nil
}

// Touch updates expiresAt without modifying value, only when key has an
// unexpired record.
func (s *Store) Touch(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	cmd := s.client.B().Pexpireat().Key(s.key(key)).MillisecondsTimestamp(expiresAt.UnixMilli()).Build()
	n, err := s.client.Do(ctx, cmd).AsInt64()
	if err != nil {
		return false, fmt.Errorf("valkeystore: touching %s: %w", key, err)
	}
	return n > 0, nil
}

// Delete removes records for keys and returns how many unexpired records were
// deleted.
func (s *Store) Delete(ctx context.Context, keys ...string) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	pkeys := make([]string, len(keys))
	for i, k := range keys {
		pkeys[i] = s.key(k)
	}
	n, err := s.client.Do(ctx, s.client.B().Del().Key(pkeys...).Build()).AsInt64()
	if err != nil {
		return 0, fmt.Errorf("valkeystore: deleting keys: %w", err)
	}
	return int(n), nil
}
