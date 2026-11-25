package storetest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"lds.li/session"
)

// RunComplianceTest verifies that store satisfies the [session.Store] contract.
//
// The cleanup function should reset the store to a clean state (e.g., delete
// all keys). It is called before each subtest and on test cleanup.
func RunComplianceTest(t *testing.T, store session.Store, cleanup func()) {
	reset := func() {
		if cleanup != nil {
			cleanup()
		}
	}
	reset()
	t.Cleanup(reset)

	t.Run("AddGetDelete", func(t *testing.T) {
		reset()
		ctx := context.Background()
		key := "s:{abc}:rec:1"
		val1 := []byte{1, '{', '"', 'a', '"', ':', '1', '}'}
		val2 := []byte{1, '{', '"', 'a', '"', ':', '2', '}'}
		exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

		added, err := store.Add(ctx, key, exp, val1)
		if err != nil {
			t.Fatalf("Add() error = %v", err)
		}
		if !added {
			t.Fatal("Add() = false, want true")
		}

		// Second Add on an unexpired key must not overwrite.
		added, err = store.Add(ctx, key, exp.Add(time.Hour), val2)
		if err != nil {
			t.Fatalf("second Add() error = %v", err)
		}
		if added {
			t.Fatal("second Add() = true, want false")
		}

		items, err := store.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if len(items) != 1 || !items[0].Found {
			t.Fatalf("Get() = %+v, want 1 found item", items)
		}
		if !bytes.Equal(items[0].Value, val1) {
			t.Fatalf("Get() value = %q, want %q", items[0].Value, val1)
		}
		assertTimeClose(t, items[0].ExpiresAt, exp)

		deleted, err := store.Delete(ctx, key)
		if err != nil {
			t.Fatalf("Delete() error = %v", err)
		}
		if deleted != 1 {
			t.Fatalf("Delete() = %d, want 1", deleted)
		}

		// Deleting again reports 0.
		deleted, err = store.Delete(ctx, key)
		if err != nil {
			t.Fatalf("second Delete() error = %v", err)
		}
		if deleted != 0 {
			t.Fatalf("second Delete() = %d, want 0", deleted)
		}

		items, err = store.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get() after delete error = %v", err)
		}
		if len(items) != 1 || items[0].Found {
			t.Fatalf("Get() after delete = %+v, want not found", items)
		}
	})

	t.Run("MultiKeyGetAndDelete", func(t *testing.T) {
		reset()
		ctx := context.Background()
		exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

		items, err := store.Get(ctx)
		if err != nil {
			t.Fatalf("Get() with 0 keys error = %v", err)
		}
		if len(items) != 0 {
			t.Fatalf("Get() with 0 keys len = %d, want 0", len(items))
		}

		if ok, err := store.Add(ctx, "s:{m}:k1", exp, []byte("v1")); err != nil || !ok {
			t.Fatalf("Add k1 = %v, %v", ok, err)
		}
		if ok, err := store.Add(ctx, "s:{m}:k3", exp, []byte("v3")); err != nil || !ok {
			t.Fatalf("Add k3 = %v, %v", ok, err)
		}

		items, err = store.Get(ctx, "s:{m}:k1", "s:{m}:k2", "s:{m}:k3")
		if err != nil {
			t.Fatalf("multi Get() error = %v", err)
		}
		if len(items) != 3 {
			t.Fatalf("multi Get() len = %d, want 3", len(items))
		}
		if !items[0].Found || !bytes.Equal(items[0].Value, []byte("v1")) {
			t.Fatalf("items[0] = %+v, want v1", items[0])
		}
		if items[1].Found {
			t.Fatalf("items[1] = %+v, want not found", items[1])
		}
		if !items[2].Found || !bytes.Equal(items[2].Value, []byte("v3")) {
			t.Fatalf("items[2] = %+v, want v3", items[2])
		}

		deleted, err := store.Delete(ctx, "s:{m}:k1", "s:{m}:k2", "s:{m}:k3")
		if err != nil {
			t.Fatalf("multi Delete() error = %v", err)
		}
		if deleted != 2 {
			t.Fatalf("multi Delete() = %d, want 2", deleted)
		}
	})

	t.Run("Replace", func(t *testing.T) {
		reset()
		ctx := context.Background()
		key := "s:{r}:rec:1"
		exp1 := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
		exp2 := exp1.Add(time.Hour)

		replaced, err := store.Replace(ctx, key, exp1, []byte("nope"))
		if err != nil {
			t.Fatalf("Replace missing error = %v", err)
		}
		if replaced {
			t.Fatal("Replace missing = true, want false")
		}

		if ok, err := store.Add(ctx, key, exp1, []byte("v1")); err != nil || !ok {
			t.Fatalf("Add = %v, %v", ok, err)
		}

		replaced, err = store.Replace(ctx, key, exp2, []byte("v2"))
		if err != nil {
			t.Fatalf("Replace existing error = %v", err)
		}
		if !replaced {
			t.Fatal("Replace existing = false, want true")
		}

		items, err := store.Get(ctx, key)
		if err != nil || len(items) != 1 || !items[0].Found {
			t.Fatalf("Get after Replace = %+v, %v", items, err)
		}
		if !bytes.Equal(items[0].Value, []byte("v2")) {
			t.Fatalf("value = %q, want v2", items[0].Value)
		}
		assertTimeClose(t, items[0].ExpiresAt, exp2)
	})

	t.Run("Touch", func(t *testing.T) {
		reset()
		ctx := context.Background()
		key := "s:{t}:rec:1"
		exp1 := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
		exp2 := exp1.Add(2 * time.Hour)

		touched, err := store.Touch(ctx, key, exp1)
		if err != nil {
			t.Fatalf("Touch missing error = %v", err)
		}
		if touched {
			t.Fatal("Touch missing = true, want false")
		}

		if ok, err := store.Add(ctx, key, exp1, []byte("keep")); err != nil || !ok {
			t.Fatalf("Add = %v, %v", ok, err)
		}

		touched, err = store.Touch(ctx, key, exp2)
		if err != nil {
			t.Fatalf("Touch existing error = %v", err)
		}
		if !touched {
			t.Fatal("Touch existing = false, want true")
		}

		items, err := store.Get(ctx, key)
		if err != nil || len(items) != 1 || !items[0].Found {
			t.Fatalf("Get after Touch = %+v, %v", items, err)
		}
		if !bytes.Equal(items[0].Value, []byte("keep")) {
			t.Fatalf("Touch modified value: got %q, want keep", items[0].Value)
		}
		assertTimeClose(t, items[0].ExpiresAt, exp2)
	})

	t.Run("ExpiredRecordsTreatedAsAbsent", func(t *testing.T) {
		reset()
		ctx := context.Background()
		key := "s:{e}:rec:1"
		past := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Second)
		future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

		if _, err := store.Add(ctx, key, past, []byte("old")); err != nil {
			t.Fatalf("Add expired error = %v", err)
		}

		if replaced, err := store.Replace(ctx, key, future, []byte("new")); err != nil || replaced {
			t.Fatalf("Replace expired = %v, %v; want false, nil", replaced, err)
		}
		if touched, err := store.Touch(ctx, key, future); err != nil || touched {
			t.Fatalf("Touch expired = %v, %v; want false, nil", touched, err)
		}
		if deleted, err := store.Delete(ctx, key); err != nil || deleted != 0 {
			t.Fatalf("Delete expired = %d, %v; want 0, nil", deleted, err)
		}

		// Add must succeed over an expired-but-unswept record.
		if _, err := store.Add(ctx, key, past, []byte("old2")); err != nil {
			t.Fatalf("Add expired again error = %v", err)
		}
		added, err := store.Add(ctx, key, future, []byte("fresh"))
		if err != nil || !added {
			t.Fatalf("Add over expired = %v, %v; want true, nil", added, err)
		}
		items, err := store.Get(ctx, key)
		if err != nil || len(items) != 1 || !items[0].Found || !bytes.Equal(items[0].Value, []byte("fresh")) {
			t.Fatalf("Get after re-Add = %+v, %v", items, err)
		}
	})

	t.Run("DefensiveSliceCopies", func(t *testing.T) {
		reset()
		ctx := context.Background()
		key := "s:{c}:rec:1"
		exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

		in := []byte("original")
		if ok, err := store.Add(ctx, key, exp, in); err != nil || !ok {
			t.Fatalf("Add = %v, %v", ok, err)
		}
		in[0] = 'X'

		items, err := store.Get(ctx, key)
		if err != nil || len(items) != 1 || !items[0].Found {
			t.Fatalf("Get = %+v, %v", items, err)
		}
		if string(items[0].Value) != "original" {
			t.Fatalf("store retained input slice: got %q", items[0].Value)
		}

		items[0].Value[0] = 'Y'
		items2, err := store.Get(ctx, key)
		if err != nil || len(items2) != 1 || !items2[0].Found {
			t.Fatalf("second Get = %+v, %v", items2, err)
		}
		if string(items2[0].Value) != "original" {
			t.Fatalf("store returned shared slice: got %q", items2[0].Value)
		}
	})

	t.Run("GC", testGC(store, reset))
}

func assertTimeClose(t *testing.T, got, want time.Time) {
	t.Helper()
	if got.IsZero() {
		t.Fatalf("ExpiresAt is zero, want ~%v", want)
	}
	diff := got.Sub(want)
	if diff < 0 {
		diff = -diff
	}
	if diff > 2*time.Second {
		t.Fatalf("ExpiresAt = %v, want within 2s of %v (diff %v)", got, want, diff)
	}
}

// GC is an optional interface for Store implementations that support explicit
// garbage collection of expired records.
type GC interface {
	GC(ctx context.Context) (deleted int, _ error)
}

func testGC(store session.Store, reset func()) func(t *testing.T) {
	return func(t *testing.T) {
		gc, ok := store.(GC)
		if !ok {
			t.Skip("Store implementation does not support GC")
		}
		reset()

		ctx := context.Background()
		past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

		if _, err := store.Add(ctx, "s:{gc}:expired", past, []byte("old")); err != nil {
			t.Fatalf("Add expired error = %v", err)
		}
		if ok, err := store.Add(ctx, "s:{gc}:valid", future, []byte("live")); err != nil || !ok {
			t.Fatalf("Add valid = %v, %v", ok, err)
		}

		deleted, err := gc.GC(ctx)
		if err != nil {
			t.Fatalf("GC() error = %v", err)
		}
		if deleted < 1 {
			t.Fatalf("GC() deleted = %d, want >= 1", deleted)
		}

		items, err := store.Get(ctx, "s:{gc}:expired", "s:{gc}:valid")
		if err != nil {
			t.Fatalf("Get after GC error = %v", err)
		}
		if items[0].Found {
			t.Fatal("expired key still found after GC")
		}
		if !items[1].Found || !bytes.Equal(items[1].Value, []byte("live")) {
			t.Fatalf("valid key after GC = %+v, want live", items[1])
		}
	}
}
