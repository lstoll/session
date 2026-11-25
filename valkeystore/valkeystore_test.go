package valkeystore

import "testing"

func TestNewRejectsNilClient(t *testing.T) {
	if _, err := New(nil, nil); err == nil {
		t.Fatal("New accepted nil client")
	}
}
