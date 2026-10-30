package ws

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// modelFuzzSeeds returns the byte streams every connection-level fuzz
// target seeds itself with from the committed model-based traces: each
// trace's frames (the shared wire encoding of the reassembly machine,
// hex) concatenated into one peer-traffic stream. The traces are the
// model's minimal BFS witnesses for every (state, frame) cell of the
// reassembly, close-handshake, RSV1, and DEFLATE state machines, so
// the corpus starts the fuzzer in states a hand-crafted list cannot
// reach, and the fuzzer mutates around those witnesses instead of
// rediscovering them. The reader mirrors loadTraces' file filter (the
// machine's own listing, NOTES.json and DIFFS.json excluded); a trace
// with no frames contributes nothing.
func modelFuzzSeeds() [][]byte {
	seen := make(map[string]bool)
	var seeds [][]byte
	for _, dir := range []string{
		filepath.Join("testdata", "mbt"),
		filepath.Join("testdata", "closehandshake"),
		filepath.Join("testdata", "deflate"),
		filepath.Join("testdata", "deflstate"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".json") ||
				name == "NOTES.json" || name == "DIFFS.json" {
				continue
			}
			// The path is the fixed testdata dir plus a filename from
			// its own listing, never external input.
			b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // fixed testdata dir + own listing
			if err != nil {
				continue
			}
			var tr struct {
				Frames []string `json:"frames"`
			}
			err = json.Unmarshal(b, &tr)
			if err != nil || len(tr.Frames) == 0 {
				continue
			}
			var buf []byte
			for _, h := range tr.Frames {
				fb, err := hex.DecodeString(h)
				if err != nil {
					break
				}
				buf = append(buf, fb...)
			}
			if len(buf) == 0 || seen[string(buf)] {
				continue
			}
			seen[string(buf)] = true
			seeds = append(seeds, buf)
		}
	}
	return seeds
}
