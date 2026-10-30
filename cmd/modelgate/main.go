// Command modelgate enforces the verification-artifact invariants documented in
// AGENTS.md and doc/MODEL-HYGIENE.md: the RFC-correctness models in
// model/gen/ are a standalone verification artifact, and the containment
// (model/cost/) and termination (model/live/) artifacts are separately
// modeled, separately ledgered, and never borrow each other's authority.
//
// It checks six things, all statically — no model runs, no container, no
// Python — so it is the cheapest target in the gate:
//
//  1. artifact direction — nothing in model/gen/ references model/cost/,
//     model/live/, or their ledgers; the dependency arrow points at the
//     authoritative artifact only;
//  2. RFC ledger vocabulary — every accepted divergence in
//     ws/testdata/*/NOTES.json carries an RFC citation and an id naming the
//     obligation level it diverges from, and no entry argues from cost;
//  3. containment ledger — model/cost/LEDGER.json entries state a checkable
//     envelope (a comparison), name the `go test` functions that measure it,
//     require each of those to still exist in ws/*_test.go, and never cite the
//     RFC as their justification;
//  4. assumption ledger — model/live/ASSUMPTIONS.json entries are A-numbered,
//     stated, sourced, and list the properties that consume them;
//  5. alphabet stability — each RFC machine's attacker-visible frame alphabet
//     matches model/gen/AXES.json, and a new class carries an
//     `# axis <name> — RFC <section>` marker in that machine;
//  6. difference attribution — every M_R/M_I divergence allowlist
//     (ws/testdata/*/DIFFS.json, the M_I = M_R + differences relation the
//     trace replayers check against) names only DIFFERENCES.json ids (the
//     shared vocabulary is imported, never re-declared), each with a note
//     stating what the family is.
//
// -deletion-test proves the standalone claim dynamically instead of statically:
// it copies the RFC artifact's own inputs (model/gen, ws/testdata, the recipes)
// to a scratch directory — leaving model/cost and model/live behind, which *is*
// the deletion — and runs the RFC verification targets there. A model that had
// quietly learned to read a cost counter or an assumption id fails, and the
// failure names the target. It runs Python only (no container, no Go), so it
// costs a few minutes and stays out of `make gate`; see the deletion-test rule
// in doc/MODEL-HYGIENE.md.
//
// -run-pattern prints the `go test -run` pattern covering every containment
// envelope's tests, so `make cost` measures what the ledger says without the
// Makefile keeping its own list; it fails if a listed test is gone, because
// `go test -run` would otherwise match nothing and report that as success.
//
// Usage:
//
//	go run ./cmd/modelgate              // check
//	go run ./cmd/modelgate -write-axes  // re-baseline after a justified axis change
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	exitBadArgs = 2
	exitFailure = 1
)

// Paths, relative to the repository root.
const (
	rfcDir       = "model/gen"
	testdataDir  = "ws/testdata"
	axesFile     = "model/gen/AXES.json"
	costLedger   = "model/cost/LEDGER.json"
	assumptions  = "model/live/ASSUMPTIONS.json"
	wsTestsDir   = "ws"
	costArtifact = "model/cost"
	liveArtifact = "model/live"
	implArtifact = "model/impl"

	implDifferences = "model/impl/DIFFERENCES.json"
)

// deletionScratchKeep is how much of a failed model run's output to echo: the
// recipes print their failure at the end, and the head is just Python's
// progress noise.
const deletionScratchKeep = 20

// Scratch-copy modes. The copy is private to the run (the temp directory is
// 0700), so the sources' group/other bits are dropped rather than carried:
// 0600 files and 0750 directories are all `make` and `python3` need.
const (
	deletionDirPerm  = 0o750
	deletionFilePerm = 0o600
)

// Finding-slice capacity hints: each check finds few problems per run, and
// sizing the slice up front keeps the append path allocation-free in the
// common (clean) case.
const (
	findingsCheckHint = 5 // one slice of findings per check in main
	findingsRunHint   = 4
	findingsEntryHint = 2
)

// axesFilePerm is the mode for the committed baseline: a source artifact,
// world-readable like the model files it describes.
const axesFilePerm = 0o644

// errWitnessMissing is the static error behind the "a containment envelope
// points at a test that does not exist" report.
var errWitnessMissing = errors.New("measuring test(s) not found")

// errScratchDirty is the static error behind "the scratch copy still has a
// downstream artifact": the deletion did not happen, so its run would prove
// nothing about the RFC artifact's independence.
var errScratchDirty = errors.New("scratch copy still contains a downstream artifact")

// rfcCitation matches the "RFC 6455 7.1.5" style citation every RFC-ledger
// entry and every axis marker must carry.
var rfcCitation = regexp.MustCompile(`RFC [0-9]+`)

// obligationID matches a ledger id naming the obligation level it accepts a
// divergence from — the trace runner's own vocabulary.
var obligationID = regexp.MustCompile(`^(MUST|SHOULD|MAY):`)

// assumptionID is the A-numbering of the termination artifact's assumptions.
var assumptionID = regexp.MustCompile(`^A[0-9]+$`)

// testFuncName is a well-formed `go test` selector, which is what a containment
// envelope's `tests` list must contain.
var testFuncName = regexp.MustCompile(`^Test[A-Za-z0-9_]*$`)

// testFuncDecl finds a Go test function definition, which is what resolves the
// names a containment witness points at.
var testFuncDecl = regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)

// axisMarker is a complete axis justification: `# axis <name> — RFC <section>`.
var axisMarker = regexp.MustCompile(`# axis ([A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*) .*RFC [0-9]+`)

// axisNameAny finds every axis marker's name, citation or no citation, so a
// marker missing its citation is reported rather than silently ignored.
var axisNameAny = regexp.MustCompile(`# axis ([A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*)`)

// costVocabulary are the arguments that belong to the containment artifact. An
// RFC ledger entry using one has stopped citing the specification and started
// citing expense, which is how a standalone artifact loses its authority
// without anyone deciding that it should.
func costVocabulary() []string {
	return []string{
		"cost", "expensive", "allocat", "slow", "budget", "performance", "benchmark",
		"throughput", "latency",
	}
}

// forbiddenRefs are substrings that would make the RFC artifact depend on a
// downstream one, or read a downstream ledger.
func forbiddenRefs() []string {
	return []string{
		"model/cost", "model.cost", "model/live", "model.live", "model/impl", "model.impl",
		"testdata/cost", "LEDGER.json", "ASSUMPTIONS.json", "DIFFERENCES.json",
	}
}

// assumptionSources are the parties that can be relied on to hold an A-id
// true: naming them is what makes a termination verdict auditable.
func assumptionSources() []string {
	return []string{"peer", "transport", "application", "stdlib", "project"}
}

// machine describes how to extract one RFC machine's attacker-visible frame
// alphabet. Each machine builds its table differently (a literal dict, a
// _frame() call per class, a close-body table), so the extraction is declared
// rather than guessed.
type machine struct {
	path    string
	pattern *regexp.Regexp
}

// machines lists the RFC artifact's alphabets. A new RFC machine joins here,
// and every new class in one needs an axis marker.
func machines() []machine {
	return []machine{
		{"model/gen/common.py", regexp.MustCompile(`^\s+"([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*)":\s*dict\(`)},
		{"model/gen/deflate.py", regexp.MustCompile(`_frame\("([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*)"`)},
		{"model/gen/closehandshake.py", regexp.MustCompile(`^\s+"([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)*)":\s*b"`)},
	}
}

// rfcLedgerEntry is one accepted RFC divergence.
type rfcLedgerEntry struct {
	ID     string `json:"id"`
	Basis  string `json:"basis"`
	Reason string `json:"reason"`
}

// implDifference is one declared departure of the implementation model (M_I) from
// the RFC-strict model (M_R). Driver names which of the three commitments the
// departure serves; pinned means strict mode may not remove it, because
// compatibility, security, or safety depends on the departure itself and not on
// the tolerance it happens to grant; observed carries the evidence for a
// compatibility departure, and a compatibility departure with no evidence must
// say so out loud rather than have folklore supply it.
type implDifference struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Driver           string   `json:"driver"`
	Pinned           bool     `json:"pinned"`
	Status           string   `json:"status"`
	RFC              string   `json:"rfc"`
	Impl             string   `json:"impl"`
	Observed         []string `json:"observed"`
	NeedsObservation bool     `json:"needsObservation"`
	Notes            string   `json:"notes"`
}

func validDriver(driver string) bool {
	return driver == "compat" || driver == "security" || driver == "safety"
}

func validStatus(status string) bool {
	return status == "active" || status == "pending"
}

// checkImplDifferences validates the M_I difference table. It does not yet sweep
// the two machines against each other (that is make impl-model); what it does
// guarantee is that every declared departure is attributed, evidenced, and
// reachable by name, so the table cannot quietly become a list of excuses.
func checkImplDifferences(root string) []string {
	findings := make([]string, 0, findingsCheckHint)

	var entries []implDifference

	readErr := readJSON(filepath.Join(root, implDifferences), &entries)
	if readErr != nil {
		return append(findings, fmt.Sprintf("%v (the difference table must exist; an empty array "+
			"is the correct contents while no departure is declared)", readErr))
	}

	seen := make(map[string]bool, len(entries))

	for _, entry := range entries {
		findings = append(findings, implDifferenceFindings(seen, entry)...)
	}

	return findings
}

// diffAllowlistEntry is one accepted M_R/M_I difference family in a machine's
// divergence allowlist (ws/testdata/*/DIFFS.json): the DIFFERENCES.json id the
// machine's cells attribute to, with a note stating what the family is.
type diffAllowlistEntry struct {
	ID   string `json:"id"`
	Note string `json:"note"`
}

// checkDiffAllowlists validates every ws/testdata/*/DIFFS.json against the
// difference table: an allowlist id that DIFFERENCES.json does not carry is a
// divergence attributed to nothing (the M_I = M_R + differences relation
// breaks), and an entry with no note states no family.
func checkDiffAllowlists(root string) []string {
	findings := make([]string, 0, findingsCheckHint)

	var declared []implDifference
	declaredErr := readJSON(filepath.Join(root, implDifferences), &declared)
	if declaredErr != nil {
		return append(findings, fmt.Sprintf("cannot validate the divergence allowlists: %v", declaredErr))
	}
	hasID := make(map[string]bool, len(declared))
	for _, entry := range declared {
		hasID[entry.ID] = true
	}

	paths, globErr := filepath.Glob(filepath.Join(root, testdataDir, "*", "DIFFS.json"))
	if globErr != nil {
		return append(findings, fmt.Sprintf("cannot list the divergence allowlists: %v", globErr))
	}

	for _, path := range paths {
		rel := relTo(root, path)
		var entries []diffAllowlistEntry
		listErr := readJSON(path, &entries)
		if listErr != nil {
			findings = append(findings, fmt.Sprintf("%s: %v (an empty allowlist is a parse error, "+
				"not a valid content — a machine with no differences carries no DIFFS.json)", rel, listErr))

			continue
		}
		seen := make(map[string]bool, len(entries))
		for _, entry := range entries {
			switch {
			case entry.ID == "":
				findings = append(findings, rel+": entry with no id")
			case !strings.HasPrefix(entry.ID, "DIFF:"):
				findings = append(findings, fmt.Sprintf("%s: id %q must carry the DIFF: prefix", rel, entry.ID))
			case !hasID[entry.ID]:
				findings = append(findings, fmt.Sprintf("%s: %q is attributed but not declared in %s",
					rel, entry.ID, implDifferences))
			case entry.Note == "":
				findings = append(findings, fmt.Sprintf("%s: %q names no family (the note is what makes the "+
					"attribution reviewable)", rel, entry.ID))
			case seen[entry.ID]:
				findings = append(findings, fmt.Sprintf("%s: duplicate id %q", rel, entry.ID))
			}
			seen[entry.ID] = true
		}
	}

	return findings
}

// implDifferenceFindings validates one declared departure. seen is the id set
// carried across the sweep, so a duplicate is reported where it reappears.
func implDifferenceFindings(seen map[string]bool, entry implDifference) []string {
	findings := make([]string, 0, findingsCheckHint)

	switch {
	case entry.ID == "":
		findings = append(findings, implDifferences+": entry with no id")
	case !strings.HasPrefix(entry.ID, "DIFF:"):
		findings = append(findings, fmt.Sprintf("%s: id %q must carry the DIFF: prefix",
			implDifferences, entry.ID))
	case seen[entry.ID]:
		findings = append(findings, fmt.Sprintf("%s: duplicate id %q", implDifferences, entry.ID))
	}

	seen[entry.ID] = true

	if !validDriver(entry.Driver) {
		findings = append(findings, fmt.Sprintf("%s: entry %q driver %q is not compat, security, "+
			"or safety — every departure from the RFC model serves one of the three commitments "+
			"that outrank it", implDifferences, entry.ID, entry.Driver))
	}

	if !validStatus(entry.Status) {
		findings = append(findings, fmt.Sprintf("%s: entry %q status %q is not active or pending",
			implDifferences, entry.ID, entry.Status))
	}

	if entry.Status == "pending" && entry.Notes == "" {
		findings = append(findings, fmt.Sprintf("%s: pending entry %q has no notes saying what is "+
			"still missing", implDifferences, entry.ID))
	}

	if entry.RFC == "" || entry.Impl == "" {
		findings = append(findings, fmt.Sprintf("%s: entry %q must state both the RFC behavior and "+
			"this implementation's behavior — an unattributed difference cannot be reviewed",
			implDifferences, entry.ID))
	}

	if entry.Driver == "compat" && len(entry.Observed) == 0 && !entry.NeedsObservation {
		findings = append(findings, fmt.Sprintf("%s: compatibility entry %q cites no third-party "+
			"observation and does not set needs_observation — compatibility means peers that exist, "+
			"not tolerance we would like to keep", implDifferences, entry.ID))
	}

	return findings
}

// costLedgerEntry is one accepted resource envelope. Tests is the executable
// half: the `go test` functions that measure the envelope, each of which must
// still exist in ws/*_test.go, and the list `make cost` runs.
type costLedgerEntry struct {
	ID       string   `json:"id"`
	Envelope string   `json:"envelope"`
	Measured string   `json:"measured"`
	Tests    []string `json:"tests"`
	Witness  string   `json:"witness"`
	Reason   string   `json:"reason"`
}

// assumption is one named liveness precondition.
type assumption struct {
	ID         string   `json:"id"`
	Statement  string   `json:"statement"`
	Source     string   `json:"source"`
	Dependents []string `json:"dependents"`
	Rationale  string   `json:"rationale"`
}

func main() {
	root := flag.String("repo", ".", "repository root")
	write := flag.Bool("write-axes", false, "rewrite the RFC-machine alphabet baseline")
	pattern := flag.Bool("run-pattern", false, "print the go test -run pattern for the containment ledger's witnesses")
	deletion := flag.Bool("deletion-test", false,
		"run the RFC verification targets in a scratch copy without model/cost and model/live")
	flag.Parse()

	if *deletion {
		err := runDeletionTest(*root)
		if err != nil {
			log.Fatalf("modelgate: %v", err)
		}

		return
	}

	if *write {
		err := writeAxes(*root)
		if err != nil {
			log.Fatalf("modelgate: %v", err)
		}

		return
	}

	if *pattern {
		err := printCostRunPattern(*root)
		if err != nil {
			log.Fatalf("modelgate: %v", err)
		}

		return
	}

	findings := make([]string, 0, findingsCheckHint)
	findings = append(findings, checkArtifactDirection(*root)...)
	findings = append(findings, checkRFCLEDgers(*root)...)
	findings = append(findings, checkCostLedger(*root)...)
	findings = append(findings, checkAssumptions(*root)...)
	findings = append(findings, checkImplDifferences(*root)...)
	findings = append(findings, checkDiffAllowlists(*root)...)
	findings = append(findings, checkAxes(*root)...)

	for _, finding := range findings {
		outf("FAIL: %s\n", finding)
	}

	if len(findings) > 0 {
		outf("\nmodelgate: %d finding(s); see doc/MODEL-HYGIENE.md\n", len(findings))
		os.Exit(exitFailure)
	}

	outf("modelgate: verification-artifact invariants hold\n")
}

// deletionTargets are the RFC verification recipes: the frame-reassembly,
// close-handshake and RSV1 machines plus the two DEFLATE stream checks. All of
// them are pure Python over model/gen and ws/testdata — no container, no Go,
// and, if the invariant holds, nothing from the downstream artifacts either.
func deletionTargets() []string {
	return []string{"model", "close-model", "deflate-model", "deflstream", "deflstate"}
}

// deletionSources are the paths those recipes read. model/cost and model/live
// are deliberately absent from the list: not copying them is the deletion, so
// the scratch tree cannot fall back to a file the real tree happens to have.
func deletionSources() []string {
	return []string{"Makefile", rfcDir, testdataDir}
}

// deletedArtifacts are the directories the deletion test leaves behind: the RFC
// recipes may not read any of them, which is the point of running them in a
// scratch tree.
func deletedArtifacts() []string {
	return []string{costArtifact, implArtifact, liveArtifact}
}

func runDeletionTest(root string) error {
	scratch, mkErr := os.MkdirTemp("", "modelgate-deletion-*")
	if mkErr != nil {
		return fmt.Errorf("scratch dir: %w", mkErr)
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	for _, rel := range deletionSources() {
		copyErr := copyTree(filepath.Join(root, rel), filepath.Join(scratch, rel))
		if copyErr != nil {
			return fmt.Errorf("copy %s: %w", rel, copyErr)
		}
	}

	// The deletion is the absence of the copy; confirm it, because a scratch
	// tree that still had the artifacts would let a dependent model pass.
	for _, rel := range deletedArtifacts() {
		_, statErr := os.Stat(filepath.Join(scratch, rel))
		if statErr == nil {
			return fmt.Errorf("%w: %s", errScratchDirty, rel)
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat %s in the scratch copy: %w", rel, statErr)
		}
	}

	for _, target := range deletionTargets() {
		// No caller context to thread: the list is finite and each run is one
		// make invocation, so the context only satisfies the subprocess API.
		out, runErr := runMake(context.Background(), scratch, target)
		if runErr != nil {
			return fmt.Errorf("make %s failed with %s absent: %w\n%s",
				target, strings.Join(deletedArtifacts(), ", "), runErr,
				tailLines(out, deletionScratchKeep))
		}
		outf("deletion test: make %s passes without %s\n",
			target, strings.Join(deletedArtifacts(), ", "))
	}

	return nil
}

// runMake runs one RFC verification recipe in the scratch tree and returns its
// combined output.
func runMake(ctx context.Context, scratch, target string) (string, error) {
	//nolint:gosec // G204: target is one of deletionTargets(), scratch is this run's temp dir
	out, runErr := exec.CommandContext(ctx, "make", "-C", scratch, target).CombinedOutput()
	if runErr != nil {
		return string(out), fmt.Errorf("make %s: %w", target, runErr)
	}

	return string(out), nil
}

// copyTree copies a file or directory tree, dropping the sources' permission
// bits for the scratch modes (the copy is private to the run).
func copyTree(src, dst string) error {
	info, statErr := os.Stat(src)
	if statErr != nil {
		return fmt.Errorf("stat %s: %w", src, statErr)
	}
	if !info.IsDir() {
		return copyFile(src, dst)
	}

	walkErr := filepath.Walk(src, func(path string, entry os.FileInfo, innerErr error) error {
		if innerErr != nil {
			return fmt.Errorf("walk %s: %w", path, innerErr)
		}

		rel, relErr := filepath.Rel(src, path)
		if relErr != nil {
			return fmt.Errorf("relative path of %s: %w", path, relErr)
		}

		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			mkErr := os.MkdirAll(target, deletionDirPerm)
			if mkErr != nil {
				return fmt.Errorf("create %s: %w", target, mkErr)
			}

			return nil
		}

		return copyFile(path, target)
	})
	if walkErr != nil {
		return fmt.Errorf("copy %s: %w", src, walkErr)
	}

	return nil
}

func copyFile(src, dst string) error {
	srcFile, openErr := os.Open(src) //nolint:gosec // G304: a path under the repo root, from deletionSources()
	if openErr != nil {
		return fmt.Errorf("open %s: %w", src, openErr)
	}
	defer func() { _ = srcFile.Close() }()

	parent := filepath.Dir(dst)
	mkErr := os.MkdirAll(parent, deletionDirPerm)
	if mkErr != nil {
		return fmt.Errorf("create %s: %w", parent, mkErr)
	}

	openFlags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	//nolint:gosec // G302: fixed 0600 inside this run's private 0700 temp dir
	out, createErr := os.OpenFile(dst, openFlags, deletionFilePerm)
	if createErr != nil {
		return fmt.Errorf("create %s: %w", dst, createErr)
	}

	_, copyErr := io.Copy(out, srcFile)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("write %s: %w", dst, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", dst, closeErr)
	}

	return nil
}

// tailLines keeps the last `keep` lines of text -- the part of a failed run
// that says why it failed.
func tailLines(text string, keep int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) <= keep {
		return text
	}

	return strings.Join(lines[len(lines)-keep:], "\n")
}

// checkArtifactDirection fails any RFC-machine source that mentions the
// downstream artifacts or their ledgers.
func checkArtifactDirection(root string) []string {
	findings := make([]string, 0, findingsRunHint)

	pyFiles, globErr := filepath.Glob(filepath.Join(root, rfcDir, "*.py"))
	if globErr != nil {
		return append(findings, fmt.Sprintf("glob %s: %v", rfcDir, globErr))
	}

	for _, path := range pyFiles {
		data, readErr := os.ReadFile(path) //nolint:gosec // G304: path is a glob under the repo root, not peer input
		if readErr != nil {
			findings = append(findings, fmt.Sprintf("read %s: %v", relTo(root, path), readErr))

			continue
		}

		lineNo := 0

		for line := range strings.SplitSeq(string(data), "\n") {
			lineNo++

			for _, ref := range forbiddenRefs() {
				if strings.Contains(line, ref) {
					findings = append(findings, fmt.Sprintf(
						"%s:%d: the RFC artifact references %q — the dependency arrow points the other way",
						relTo(root, path), lineNo, ref))
				}
			}
		}
	}

	return findings
}

// checkRFCLEDgers validates every ws/testdata/*/NOTES.json: an id naming the
// obligation level, an RFC citation as the basis, and no cost argument.
func checkRFCLEDgers(root string) []string {
	findings := make([]string, 0, findingsRunHint)

	notes, globErr := filepath.Glob(filepath.Join(root, testdataDir, "*", "NOTES.json"))
	if globErr != nil {
		return append(findings, fmt.Sprintf("glob ledgers: %v", globErr))
	}

	for _, path := range notes {
		var entries []rfcLedgerEntry

		rel := relTo(root, path)

		readErr := readJSON(path, &entries)
		if readErr != nil {
			findings = append(findings, fmt.Sprintf("%v (RFC ledgers must parse: %s)", readErr, rel))

			continue
		}

		findings = append(findings, rfcLedgerEntries(rel, entries)...)
	}

	return findings
}

// rfcLedgerEntries validates the entries of one RFC ledger.
func rfcLedgerEntries(rel string, entries []rfcLedgerEntry) []string {
	findings := make([]string, 0, len(entries))

	seen := make(map[string]bool, len(entries))

	for _, entry := range entries {
		switch {
		case entry.ID == "":
			findings = append(findings, rel+": entry with no id")
		case !obligationID.MatchString(entry.ID):
			findings = append(findings, fmt.Sprintf(
				"%s: id %q must name the obligation level it diverges from "+
					"(SHOULD:… or MAY:…)", rel, entry.ID))
		case seen[entry.ID]:
			findings = append(findings, fmt.Sprintf("%s: duplicate id %q", rel, entry.ID))
		}

		seen[entry.ID] = true

		if !rfcCitation.MatchString(entry.Basis) {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q has no RFC citation in its basis — an accepted RFC divergence is "+
					"justified by the RFC text only (doc/MODEL-HYGIENE.md)", rel, entry.ID))
		}

		findings = append(findings, costArguments(rel, entry.ID, entry.Basis+" "+entry.Reason)...)
	}

	return findings
}

// costArguments reports cost-vocabulary usage inside an RFC ledger entry.
func costArguments(rel, entryID, entryText string) []string {
	findings := make([]string, 0, findingsEntryHint)

	lowered := strings.ToLower(entryText)

	for _, word := range costVocabulary() {
		if strings.Contains(lowered, word) {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q argues from %q — an RFC ledger cites the specification, never expense; "+
					"accepted resource envelopes belong in model/cost/LEDGER.json", rel, entryID, word))
		}
	}

	return findings
}

// checkCostLedger validates model/cost/LEDGER.json: every accepted envelope is
// checkable (it compares against something), pinned by a measurement, and does
// not cite the RFC as its authority.
func checkCostLedger(root string) []string {
	findings := make([]string, 0, findingsRunHint)

	var entries []costLedgerEntry

	readErr := readJSON(filepath.Join(root, costLedger), &entries)
	if readErr != nil {
		return append(findings, fmt.Sprintf("%v (the containment ledger must exist; an empty array "+
			"is the correct contents for zero envelopes)", readErr))
	}

	seen := make(map[string]bool, len(entries))

	for _, entry := range entries {
		switch {
		case entry.ID == "":
			findings = append(findings, costLedger+": entry with no id")
		case seen[entry.ID]:
			findings = append(findings, fmt.Sprintf("%s: duplicate id %q", costLedger, entry.ID))
		}

		seen[entry.ID] = true

		if !strings.ContainsAny(entry.Envelope, "<≤") {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q envelope %q is not checkable (expected a comparison, e.g. "+
					"\"inflate_work <= maxMessageSize\")", costLedger, entry.ID, entry.Envelope))
		}

		if entry.Measured == "" {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q has no `measured` field — an envelope needs the deterministic counter "+
					"that pins it", costLedger, entry.ID))
		}

		if rfcCitation.MatchString(entry.Reason) {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q cites the RFC as its justification — the containment artifact's authority "+
					"is the contract plus the measurement, not the specification", costLedger, entry.ID))
		}

		if entry.Witness == "" {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q names no witness — an envelope is accepted only with the test that "+
					"measures it", costLedger, entry.ID))
		}
	}

	return append(findings, ledgerTests(root, entries)...)
}

// ledgerTests requires every envelope to name the tests that measure it, and
// every named test to exist. An envelope nobody measures is a bound in prose
// only, and a test that was renamed away leaves the envelope standing while the
// measurement is gone — which `go test -run` reports as success.
func ledgerTests(root string, entries []costLedgerEntry) []string {
	findings := make([]string, 0, findingsEntryHint)

	tests, globErr := wsTestFuncs(root)
	if globErr != nil {
		return append(findings, fmt.Sprintf("scan %s tests: %v", wsTestsDir, globErr))
	}

	for _, entry := range entries {
		if len(entry.Tests) == 0 {
			findings = append(findings, fmt.Sprintf(
				"%s: entry %q names no `tests` — an envelope is accepted only with the "+
					"measurement that pins it", costLedger, entry.ID))
		}

		for _, name := range entry.Tests {
			if !testFuncName.MatchString(name) {
				findings = append(findings, fmt.Sprintf(
					"%s: entry %q lists %q, which is not a Go test function name",
					costLedger, entry.ID, name))

				continue
			}

			if !tests[name] {
				findings = append(findings, fmt.Sprintf(
					"%s: entry %q measures with %s, which does not exist in %s/*_test.go",
					costLedger, entry.ID, name, wsTestsDir))
			}
		}
	}

	return findings
}

// wsTestFuncs collects the test function names defined in the ws package.
func wsTestFuncs(root string) (map[string]bool, error) {
	names := map[string]bool{}

	paths, globErr := filepath.Glob(filepath.Join(root, wsTestsDir, "*_test.go"))
	if globErr != nil {
		return names, fmt.Errorf("glob %s tests: %w", wsTestsDir, globErr)
	}

	for _, path := range paths {
		src, readErr := os.ReadFile(path) //nolint:gosec // G304: path comes from that glob under the repo root
		if readErr != nil {
			return names, fmt.Errorf("read %s: %w", filepath.ToSlash(path), readErr)
		}

		for _, match := range testFuncDecl.FindAllStringSubmatch(string(src), -1) {
			names[match[1]] = true
		}
	}

	return names, nil
}

// printCostRunPattern prints the `go test -run` pattern covering every
// containment witness, so the ledger — not the Makefile — decides what the
// containment gate measures. Empty output means no envelopes. A witness naming a
// test that does not exist is an error here too: `go test -run` is content to
// match nothing, and a containment gate whose witnesses never executed must not
// report success.
func printCostRunPattern(root string) error {
	var entries []costLedgerEntry

	readErr := readJSON(filepath.Join(root, costLedger), &entries)
	if readErr != nil {
		return readErr
	}

	tests, funcErr := wsTestFuncs(root)
	if funcErr != nil {
		return funcErr
	}

	seen := map[string]bool{}

	all := make([]string, 0, len(entries))
	missing := make([]string, 0, findingsEntryHint)

	for _, entry := range entries {
		for _, name := range entry.Tests {
			switch {
			case !tests[name]:
				missing = append(missing, fmt.Sprintf("%s (entry %s)", name, entry.ID))
			case !seen[name]:
				seen[name] = true
				all = append(all, name)
			}
		}
	}

	if len(missing) > 0 {
		return fmt.Errorf("%s: %w in %s/*_test.go: %s",
			costLedger, errWitnessMissing, wsTestsDir, strings.Join(missing, ", "))
	}

	sort.Strings(all)
	outf("%s\n", strings.Join(all, "|"))

	return nil
}

// checkAssumptions validates model/live/ASSUMPTIONS.json: A-numbered, unique,
// stated, and sourced.
func checkAssumptions(root string) []string {
	findings := make([]string, 0, findingsRunHint)

	var entries []assumption

	readErr := readJSON(filepath.Join(root, assumptions), &entries)
	if readErr != nil {
		return append(findings, fmt.Sprintf("%v (every termination verdict is stated under these "+
			"assumptions; see doc/MODEL-HYGIENE.md)", readErr))
	}

	seen := make(map[string]bool, len(entries))

	for _, entry := range entries {
		switch {
		case !assumptionID.MatchString(entry.ID):
			findings = append(findings, fmt.Sprintf(
				"%s: id %q must be A-numbered (A1, A2, …)", assumptions, entry.ID))
		case seen[entry.ID]:
			findings = append(findings, fmt.Sprintf("%s: duplicate id %q", assumptions, entry.ID))
		}

		seen[entry.ID] = true

		if strings.TrimSpace(entry.Statement) == "" {
			findings = append(findings, fmt.Sprintf("%s: %s has no statement", assumptions, entry.ID))
		}

		if !slices.Contains(assumptionSources(), entry.Source) {
			findings = append(findings, fmt.Sprintf(
				"%s: %s source %q must be one of %s",
				assumptions, entry.ID, entry.Source, strings.Join(assumptionSources(), ", ")))
		}

		if entry.Dependents == nil {
			findings = append(findings, fmt.Sprintf(
				"%s: %s has no dependents list (an empty array is correct while no property consumes it)",
				assumptions, entry.ID))
		}
	}

	return findings
}

// checkAxes compares each RFC machine's frame alphabet against the committed
// baseline and requires every new class to carry an axis marker.
func checkAxes(root string) []string {
	findings := make([]string, 0, findingsRunHint)

	baseline := map[string][]string{}

	readErr := readJSON(filepath.Join(root, axesFile), &baseline)
	if readErr != nil {
		return append(findings, fmt.Sprintf("%v (re-baseline with `make model-axes` and commit the diff)",
			readErr))
	}

	for _, machine := range machines() {
		findings = append(findings, alphabetFindings(root, machine, baseline[machine.path])...)
	}

	return findings
}

// alphabetFindings checks one machine's alphabet against its baseline and
// checks its axis markers are well formed and not stale.
func alphabetFindings(root string, machine machine, baseline []string) []string {
	findings := make([]string, 0, findingsRunHint)

	classes, extractErr := extractAlphabet(filepath.Join(root, machine.path), machine.pattern)
	if extractErr != nil {
		return append(findings, extractErr.Error())
	}

	markers := axisMarkers(filepath.Join(root, machine.path))

	for _, name := range classes {
		switch {
		case slices.Contains(baseline, name), markers[name]:
			continue
		default:
			findings = append(findings, fmt.Sprintf(
				"%s: frame class %q is new — add `# axis %s — RFC <section>` to the machine (only the "+
					"RFC may widen an RFC machine), then `make model-axes`", machine.path, name, name))
		}
	}

	for _, name := range baseline {
		if !slices.Contains(classes, name) {
			findings = append(findings, fmt.Sprintf(
				"%s: baseline class %q no longer exists — re-baseline with `make model-axes`",
				machine.path, name))
		}
	}

	return append(findings, checkMarkerWellFormedness(root, machine.path)...)
}

// checkMarkerWellFormedness reports axis markers that lack an RFC citation.
func checkMarkerWellFormedness(root, rel string) []string {
	findings := make([]string, 0, findingsEntryHint)

	data, readErr := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // G304: path is a declared machine in the repo
	if readErr != nil {
		return append(findings, fmt.Sprintf("read %s: %v", rel, readErr))
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		matches := axisNameAny.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		if !axisMarker.MatchString(line) {
			findings = append(findings, fmt.Sprintf(
				"%s: axis marker for %q has no RFC citation", rel, matches[1]))
		}
	}

	return findings
}

// writeAxes regenerates the alphabet baseline.
func writeAxes(root string) error {
	baseline := make(map[string][]string, len(machines()))

	for _, machine := range machines() {
		classes, extractErr := extractAlphabet(filepath.Join(root, machine.path), machine.pattern)
		if extractErr != nil {
			return extractErr
		}

		baseline[machine.path] = classes
	}

	data, marshalErr := json.MarshalIndent(baseline, "", "  ")
	if marshalErr != nil {
		return fmt.Errorf("marshal baseline: %w", marshalErr)
	}

	data = append(data, '\n')

	writeErr := os.WriteFile(filepath.Join(root, axesFile), data, axesFilePerm)
	if writeErr != nil {
		return fmt.Errorf("write %s: %w", axesFile, writeErr)
	}

	outf("modelgate: wrote %s (%d machines)\n", axesFile, len(baseline))

	return nil
}

// extractAlphabet returns the sorted class names the pattern matches.
func extractAlphabet(path string, pattern *regexp.Regexp) ([]string, error) {
	data, readErr := os.ReadFile(path) //nolint:gosec // G304: path is a declared machine in the repo
	if readErr != nil {
		return nil, fmt.Errorf("read %s: %w", path, readErr)
	}

	seen := map[string]bool{}

	for line := range strings.SplitSeq(string(data), "\n") {
		matches := pattern.FindStringSubmatch(line)
		if matches != nil {
			seen[matches[1]] = true
		}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}

	sort.Strings(names)

	return names, nil
}

// axisMarkers returns the class names justified by an axis marker in the file.
func axisMarkers(path string) map[string]bool {
	markers := map[string]bool{}

	data, readErr := os.ReadFile(path) //nolint:gosec // G304: path is a declared machine in the repo
	if readErr != nil {
		return markers
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		matches := axisMarker.FindStringSubmatch(line)
		if matches != nil {
			markers[matches[1]] = true
		}
	}

	return markers
}

// readJSON decodes a JSON file into out, naming the file in every error.
func readJSON(path string, out any) error {
	data, readErr := os.ReadFile(path) //nolint:gosec // G304: path is a declared ledger under the repo root
	if readErr != nil {
		return fmt.Errorf("%s: %w", filepath.ToSlash(path), readErr)
	}

	unmarshalErr := json.Unmarshal(data, out)
	if unmarshalErr != nil {
		return fmt.Errorf("%s: parse: %w", filepath.ToSlash(path), unmarshalErr)
	}

	return nil
}

// relTo shortens a path for reporting.
func relTo(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(path)
	}

	return filepath.ToSlash(rel)
}

// outf formats to stdout, treating a broken stdout as fatal.
func outf(format string, args ...any) {
	_, err := fmt.Fprintf(os.Stdout, format, args...)
	if err != nil {
		log.Fatalf("write to stdout: %v", err)
	}
}
