package storee2e

import (
	"testing"

	"lds.li/session"
	"lds.li/session/storetest"
)

func TestMemoryKV_E2E(t *testing.T) {
	kv := session.NewMemoryStore()

	storetest.RunComplianceTest(t, kv, nil)
}
