package session_test

import (
	"testing"

	"lds.li/session"
	"lds.li/session/storetest"
)

func TestMemoryStoreCompliance(t *testing.T) {
	storetest.RunComplianceTest(t, session.NewMemoryStore(), nil)
}
