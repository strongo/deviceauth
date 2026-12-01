package deviceauth

import (
	"os"
	"testing"

	keyring "github.com/zalando/go-keyring"
)

func TestMain(m *testing.M) {
	// Exercise keyring wrappers against the library's in-memory backend only.
	// These tests provide no acceptance evidence for a real operating system keyring.
	keyring.MockInit()
	os.Exit(m.Run())
}
