package storee2e

import (
	"context"
	"os"
	"testing"

	"github.com/valkey-io/valkey-go"
	"lds.li/session/storetest"
	"lds.li/session/valkeystore"
)

func TestKV_Valkey(t *testing.T) {
	addr := os.Getenv("WEB_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("WEB_TEST_VALKEY_ADDR environment variable not set, skipping Valkey tests")
	}

	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress:  []string{addr},
		DisableCache: true,
	})
	if err != nil {
		t.Fatalf("Failed to connect to Valkey: %v", err)
	}
	t.Cleanup(client.Close)

	store, err := valkeystore.New(client, nil)
	if err != nil {
		t.Fatalf("valkeystore.New: %v", err)
	}

	clearFunc := func() {
		if err := client.Do(context.Background(), client.B().Flushdb().Build()).Error(); err != nil {
			t.Fatalf("Failed to flush Valkey: %v", err)
		}
	}
	t.Cleanup(clearFunc)

	storetest.RunComplianceTest(t, store, clearFunc)
}
