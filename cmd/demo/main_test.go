package main

import (
	"strings"
	"testing"
)

// TestRequireToken pins the startup gate on the demo's bearer credential:
// DEMO_TOKEN set, or an explicit -allow-default-token waiver, is required.
func TestRequireToken(t *testing.T) {
	t.Parallel()

	if msg := requireToken("operator-token", false); msg != "" {
		t.Fatalf("DEMO_TOKEN set: msg = %q, want empty (allow serve)", msg)
	}
	if msg := requireToken("", true); msg != "" {
		t.Fatalf("waiver flag: msg = %q, want empty (allow serve)", msg)
	}
	if msg := requireToken("", false); !strings.Contains(msg, "DEMO_TOKEN") {
		t.Fatalf("no token, no waiver: msg = %q, want a DEMO_TOKEN refusal", msg)
	}
}
