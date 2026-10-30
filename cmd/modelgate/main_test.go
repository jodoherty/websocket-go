package main

// The gate's own checks: the vocabulary rule, the axis-marker and alphabet
// extraction, and the ledger/assumption validation. cmd/modelgate decides
// whether the three-artifact invariant holds, so its logic is pinned the same
// way cmd/branchcov pins its count arithmetic.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestCostArguments(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		wants int
	}{
		{"pure RFC wording", "RFC 7692 6.2 is silent on failure; the MAY outcome is permitted", 0},
		{"argues from expense", "the strict reading was expensive at runtime", 1},
		{"argues from allocation", "a strict reader must allocate the whole window", 1},
		{"argues from throughput", "no measurable throughput effect", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := costArguments("x/NOTES.json", "MAY:test", tc.text)
			if len(got) != tc.wants {
				t.Fatalf("costArguments() = %d finding(s) %v, want %d", len(got), got, tc.wants)
			}
			for _, finding := range got {
				if !strings.Contains(finding, "model/cost/LEDGER.json") {
					t.Errorf("finding does not point at the containment ledger: %s", finding)
				}
			}
		})
	}
}

func TestAxisMarkerExtraction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machine.py")
	src := "FRAMES = {}\n" +
		"# axis zzextra — RFC 6455 5.4 (fragmentation)\n" +
		"    \"zzextra\": dict(op=1, fin=1),\n" +
		"    \"plain\": dict(op=2, fin=1),\n" +
		"# axis zz-trunc — RFC 6455 7.1.5 (truncated end of stream)\n" +
		"    \"zz-trunc\": dict(op=-1, fin=0),\n" +
		"# axis zzbroken (no citation here)\n"
	err := os.WriteFile(path, []byte(src), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	markers := axisMarkers(path)
	if !markers["zzextra"] {
		t.Error("axis marker with a citation was not recognised")
	}
	if !markers["zz-trunc"] {
		t.Error("dashed axis marker name was not recognised")
	}
	if markers["zzbroken"] {
		t.Error("axis marker without a citation must not count as justification")
	}

	classes, err := extractAlphabet(path, regexp.MustCompile(`^\s+"([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*)":\s*dict\(`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"plain", "zz-trunc", "zzextra"}
	if strings.Join(classes, ",") != strings.Join(want, ",") {
		t.Errorf("extractAlphabet() = %v, want %v", classes, want)
	}

	// The uncited marker is reported, and the marked class passes the new-class
	// rule while an unmarked new class fails it.
	findings := checkMarkerWellFormedness(dir, "machine.py")
	if len(findings) != 1 || !strings.Contains(findings[0], "zzbroken") {
		t.Errorf("checkMarkerWellFormedness() = %v, want one finding for zzbroken", findings)
	}

	// zzextra and zz-trunc are new but justified by their markers; the only
	// finding is the uncited marker.
	got := alphabetFindings(dir,
		machine{path: "machine.py", pattern: regexp.MustCompile(`"([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*)":\s*dict\(`)},
		[]string{"plain"})
	if len(got) != 1 {
		t.Errorf("alphabetFindings() = %v, want only the uncited-marker finding", got)
	}
}

func TestBaselineDriftIsReported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machine.py")
	err := os.WriteFile(path, []byte("    \"gone\": dict(op=1),\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	got := alphabetFindings(dir, machine{path: "machine.py", pattern: regexp.MustCompile(`"([a-zA-Z0-9_]+)":\s*dict\(`)},
		[]string{"gone", "vanished"})
	if len(got) != 1 || !strings.Contains(got[0], "vanished") {
		t.Fatalf("alphabetFindings() = %v, want one baseline-drift finding for vanished", got)
	}
}

func TestLedgerValidation(t *testing.T) {
	dir := t.TempDir()

	good := filepath.Join(dir, "NOTES.json")
	entries := []rfcLedgerEntry{
		{ID: "MAY:ok", Basis: "RFC 7692 7.2.1 (shape)", Reason: "the RFC permits it"},
		{ID: "SHOULD:uncited", Basis: "project policy", Reason: "no citation here"},
		{ID: "naked-id", Basis: "RFC 6455 7.4", Reason: "id names no obligation level"},
		{ID: "MAY:costly", Basis: "RFC 6455 7.4", Reason: "the strict rule was slow"},
		{ID: "MAY:ok", Basis: "RFC 6455 7.4", Reason: "duplicate id"},
	}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(good, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	findings := rfcLedgerEntries("NOTES.json", entries)
	joined := strings.Join(findings, "\n")

	for _, want := range []string{"SHOULD:uncited", "naked-id", "argues from", "duplicate id"} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "MAY:ok has") {
		t.Errorf("the clean entry was reported:\n%s", joined)
	}
}

func TestCostLedgerRejectsSilentEntries(t *testing.T) {
	// An envelope that does not compare, with no measurement, no witness, and
	// justified by the RFC: four findings, because the containment artifact may
	// do none of those things.
	if got := checkCostLedger(entryRoot(t, costLedger, []costLedgerEntry{{
		ID: "ENV:x", Envelope: "work is bounded", Reason: "RFC 6455 7.4",
	}})); len(got) != 5 {
		t.Errorf("checkCostLedger() = %v, want 5 findings", got)
	}
}

func TestLedgerTestsMustExist(t *testing.T) {
	root := t.TempDir()

	err := os.MkdirAll(filepath.Join(root, wsTestsDir), 0o750)
	if err != nil {
		t.Fatal(err)
	}

	src := "package ws\n\nfunc TestMeasured(t *testing.T) {}\n"
	err = os.WriteFile(filepath.Join(root, wsTestsDir, "cost_test.go"), []byte(src), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	entries := []costLedgerEntry{
		{
			ID:       "ENV:work",
			Envelope: "work <= limit",
			Measured: "counter",
			Tests:    []string{"TestMeasured", "TestNeverWritten", "helperNotATest"},
		},
		{
			ID:       "ENV:nameless",
			Envelope: "work <= limit",
			Measured: "counter",
		},
	}

	findings := ledgerTests(root, entries)
	joined := strings.Join(findings, "\n")

	for _, want := range []string{"TestNeverWritten", "helperNotATest", "ENV:nameless"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ledgerTests() findings missing %q:\n%s", want, joined)
		}
	}

	// The test that does exist is not reported.
	if strings.Contains(joined, "measures with TestMeasured") {
		t.Errorf("the existing test was reported:\n%s", joined)
	}

	// A ledger with no entries has no measurements to demand.
	if got := ledgerTests(root, nil); len(got) != 0 {
		t.Errorf("ledgerTests(nil) = %v, want none", got)
	}
}

func TestAssumptionsRejectSilentEntries(t *testing.T) {
	// A mis-numbered assumption with no statement, an unknown source, and no
	// dependents list: four findings, one per missing piece of the audit trail.
	if got := checkAssumptions(entryRoot(t, assumptions, []assumption{{
		ID: "B1", Source: "vibes",
	}})); len(got) != 4 {
		t.Errorf("checkAssumptions() = %v, want 4 findings", got)
	}
}

// entryRoot builds a throwaway repo root holding one ledger file at rel.
func entryRoot[T any](t *testing.T, rel string, entries []T) string {
	t.Helper()

	root := t.TempDir()
	path := filepath.Join(root, rel)

	err := os.MkdirAll(filepath.Dir(path), 0o750)
	if err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(path, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return root
}

func TestArtifactDirectionCatchesBackwardReferences(t *testing.T) {
	root := t.TempDir()

	py := `from common import trans
import model.cost.cost  # backward!
`
	err := os.MkdirAll(filepath.Join(root, rfcDir), 0o750)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(filepath.Join(root, rfcDir, "machine.py"), []byte(py), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	findings := checkArtifactDirection(root)
	if len(findings) != 1 {
		t.Fatalf("checkArtifactDirection() = %v, want one finding", findings)
	}
	if !strings.Contains(findings[0], "machine.py:2") || !strings.Contains(findings[0], "model.cost") {
		t.Errorf("finding does not name the offending file:line and reference: %s", findings[0])
	}
}

func TestReadJSONNamesTheFile(t *testing.T) {
	var entries []rfcLedgerEntry

	err := readJSON(filepath.Join(t.TempDir(), "absent.json"), &entries)
	if err == nil {
		t.Fatal("readJSON() of a missing file succeeded")
	}
	if !strings.Contains(err.Error(), "absent.json") {
		t.Errorf("error does not name the file: %v", err)
	}
}

func TestDeletionCopyList(t *testing.T) {
	sources := deletionSources()

	want := []string{"Makefile", rfcDir, testdataDir}
	for _, w := range want {
		if !slices.Contains(sources, w) {
			t.Errorf("deletionSources() = %v, missing %q the RFC recipes read", sources, w)
		}
	}

	// The deletion is the copy list: an artifact that is copied along cannot be
	// the thing whose absence is being proved.
	for _, forbidden := range []string{costArtifact, liveArtifact, implArtifact, costLedger, assumptions,
		implDifferences} {
		if slices.Contains(sources, forbidden) {
			t.Errorf("deletionSources() copies %q; the scratch tree must not contain it", forbidden)
		}
	}

	targets := deletionTargets()
	for _, w := range []string{"model", "close-model", "deflate-model", "deflstream", "deflstate"} {
		if !slices.Contains(targets, w) {
			t.Errorf("deletionTargets() = %v, missing %q", targets, w)
		}
	}
}

func TestCopyTree(t *testing.T) {
	src := t.TempDir()
	files := map[string]string{
		"gen/machine.py":    "FRAMES = {}\n",
		"gen/deep/check.py": "print(1)\n",
		"Containerfile":     "FROM scratch\n",
	}

	for rel, body := range files {
		path := filepath.Join(src, rel)
		mkErr := os.MkdirAll(filepath.Dir(path), 0o750)
		if mkErr != nil {
			t.Fatal(mkErr)
		}
		wErr := os.WriteFile(path, []byte(body), 0o600)
		if wErr != nil {
			t.Fatal(wErr)
		}
	}

	dst := filepath.Join(t.TempDir(), "copy")
	copyErr := copyTree(src, dst)
	if copyErr != nil {
		t.Fatalf("copyTree: %v", copyErr)
	}

	for rel, body := range files {
		data, readErr := os.ReadFile(filepath.Join(dst, rel)) //nolint:gosec // G304: a path this test wrote
		if readErr != nil {
			t.Fatalf("copied tree missing %s: %v", rel, readErr)
		}
		if string(data) != body {
			t.Errorf("%s copied with wrong contents: %q, want %q", rel, data, body)
		}
	}

	// The scratch modes are the tool's, not the source's: the copy list drops
	// the sources' bits so a stray 0644 or 0777 cannot follow the tree around.
	info, statErr := os.Stat(filepath.Join(dst, "gen", "machine.py"))
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != deletionFilePerm {
		t.Errorf("copied file mode = %v, want %v", info.Mode().Perm(), deletionFilePerm)
	}

	// A single file is a tree of one (the Makefile is copied this way).
	single := filepath.Join(t.TempDir(), "Makefile")
	wErr := os.WriteFile(single, []byte("model:\n\ttrue\n"), 0o600)
	if wErr != nil {
		t.Fatal(wErr)
	}

	out := filepath.Join(t.TempDir(), "Makefile")
	copyErr = copyTree(single, out)
	if copyErr != nil {
		t.Fatalf("copyTree(file): %v", copyErr)
	}

	_, statErr = os.Stat(out)
	if statErr != nil {
		t.Errorf("copyTree(file) wrote nothing: %v", statErr)
	}
}

func TestTailLines(t *testing.T) {
	if got := tailLines("a\nb\nc\n", 2); got != "b\nc" {
		t.Errorf("tailLines(…, 2) = %q, want %q", got, "b\nc")
	}
	short := "only one line\n"
	if got := tailLines(short, 20); got != short {
		t.Errorf("tailLines of a short run should be returned whole, got %q", got)
	}
}

func TestImplDifferencesRejectUnattributedEntries(t *testing.T) {
	// An id without the prefix, an entry with no driver, one that states neither
	// behavior, a compat claim with no observation and no admission of it, a status
	// from nowhere, and a duplicate id: six findings, because each of those lets the
	// difference table stop being a justification.
	got := checkImplDifferences(entryRoot(t, implDifferences, []implDifference{
		{ID: "no-prefix", Driver: "safety", Status: "active", RFC: "r", Impl: "i"},
		{ID: "DIFF:no-driver", Status: "active", RFC: "r", Impl: "i"},
		{ID: "DIFF:silent", Driver: "security", Status: "active"},
		{ID: "DIFF:folklore", Driver: "compat", Status: "active", RFC: "r", Impl: "i"},
		{ID: "DIFF:bad-status", Driver: "safety", Status: "someday", RFC: "r", Impl: "i"},
		{ID: "DIFF:silent", Driver: "safety", Status: "active", RFC: "r", Impl: "i"},
	}))
	joined := strings.Join(got, "\n")

	for _, want := range []string{
		"DIFF: prefix", `no-driver" driver ""`, "must state both", "cites no third-party",
		"\"someday\"", "duplicate id",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings missing %q:\n%s", want, joined)
		}
	}

	if len(got) != 6 {
		t.Errorf("checkImplDifferences() = %d findings, want 6:\n%s", len(got), joined)
	}
}

func TestImplDifferencesAcceptCleanTable(t *testing.T) {
	// Evidenced compat, an admitted unevidenced compat, a pinned safety departure and
	// a pending decision with its notes: nothing to report.
	got := checkImplDifferences(entryRoot(t, implDifferences, []implDifference{
		{ID: "DIFF:observed", Driver: "compat", Status: "active", RFC: "r", Impl: "i",
			Observed: []string{"ws/deflate_test.go:TestX"}},
		{ID: "DIFF:admitted", Driver: "compat", Status: "active", RFC: "r", Impl: "i",
			NeedsObservation: true},
		{ID: "DIFF:pinned-safety", Driver: "safety", Pinned: true, Status: "active", RFC: "r", Impl: "i"},
		{ID: "DIFF:waiting", Driver: "compat", Status: "pending", RFC: "r", Impl: "i",
			NeedsObservation: true, Notes: "tests and mutants still missing"},
	}))
	if len(got) != 0 {
		t.Errorf("clean table reported %d finding(s):\n%s", len(got), strings.Join(got, "\n"))
	}
}
