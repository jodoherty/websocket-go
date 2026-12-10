GOLANGCI ?= golangci-lint
MBT_IMAGE ?= websocket-go-model:latest
WEBPY_IMAGE ?= websocket-go-websockets:latest
export WEBPY_IMAGE

.PHONY: all gate lint staticcheck test race fuzz bench coverage branchcov mcdc model-hygiene impl-model model-deletion model-axes utf8-model model model-image mbt-gen mbt-report close-model close-mbt-gen close-report deflate-model defl-gen defl-report deflstream deflstream-gen deflstate deflstate-model deflstate-gen cost cost-gen live mut multiver e2e e2e-image e2e-h2 e2e-h3 e2e-connect demo certgen

# The whole gate: strict lint (all linters), independent staticcheck
# opinion, and the full test suite under the race detector.
all: lint staticcheck test

# The complete validation gate (AGENTS.md's list plus fuzz and e2e) in one
# command: there is no CI, so this is the check to run before pushing.
gate: all race fuzz bench mcdc model-hygiene impl-model cost model close-model deflate-model deflstream deflstate deflstate-model mut branchcov coverage multiver e2e e2e-connect

# Strictest standard lint: every linter enabled. The exclusion list lives in
# .golangci.yml and is deliberately short and documented.
lint:
	$(GOLANGCI) run ./...

# staticcheck with every ST/SA/S check enabled — a second, independent
# opinion (different rule engine than golangci-lint's staticcheck linter).
staticcheck:
	staticcheck -checks=all ./...

test:
	go test ./...

race:
	go test -race ./...

# Ten seconds per fuzz target (run longer for deeper exploration:
# go test -fuzz=<target> -fuzztime=600s ./ws/). -run '^$' skips the regular
# suite (make test already runs it, and -fuzz would run it again).
FUZZ_TARGETS ?= FuzzReadFrame FuzzSessionRead FuzzRawTraffic FuzzCompressionParams FuzzSubprotocolNegotiation FuzzHandshakeResponse FuzzDialURL
fuzz:
	@for target in $(FUZZ_TARGETS); do \
		echo "fuzz: $$target"; \
		go test -fuzz=$$target -fuzztime=10s -run '^$$' ./ws/ || exit 1; \
	done

# Mutation gate: apply each curated security-relevant mutation to a scratch
# copy of ws/ws.go and require the test suite to kill it. A survivor is a
# real coverage gap (a behavior the suite does not pin); an uncompilable
# mutant is a stale registry entry. The gate first probes that the local
# toolchain can load the module, and fails if every mutant is uncompilable:
# a gate that verifies nothing must never pass. Run verbose for
# per-mutant output: go run ./cmd/mut -v.
MUT_WORKERS ?= 16
mut:
	go run ./cmd/mut -workers $(MUT_WORKERS)

bench:
	go test -bench=. -benchmem -run XXX ./ws/

coverage:
	go test -coverprofile=cov.out ./ws/ && go tool cover -func=cov.out | tail -1

# Branch coverage. Go's built-in -cover counts statements only; this
# derives per-branch outcomes (if true/false, for entry/exit, switch
# cases) from a count-mode profile with cmd/branchcov, merging the unit
# and e2e suites (the latter via -coverpkg). -min makes it a real gate:
# the run fails if merged coverage drops below 90% (the current ~92% has
# headroom over the documented structurally-unreachable error branches).
branchcov:
	go test -covermode=count -coverprofile=bc-unit.out ./ws/
	go test -covermode=count -coverpkg=./ws -coverprofile=bc-e2e.out ./e2e/
	go run ./cmd/branchcov -min 90 ws bc-unit.out bc-e2e.out

# MC/DC audit: computes the required independence pairs for every
# compound decision in ws/ and verifies each is traced to a test in
# ws/mcdc_test.go (cmd/mcdc + its registry). Fails on any new or
# untraced compound condition.
mcdc:
	go run ./cmd/mcdc ws

# Model-based validation suite (model/, doc/STATES.md): the RFC 6455
# frame-reassembly machine is transformed into a formal model (model/gen/
# common.py), encoded independently in nuXmv (gen_model.py), and its
# transitions drive a set of committed traces (ws/testdata/mbt/) replayed by
# ws/mbt_test.go.
#
# The shared UTF-8 boundary machine (model/gen/utf8bound.py, RFC 3629 per
# doc/rfc3629.txt): the exact Section 3/4 state machine over fragment
# boundaries that both the frame-reassembly machine and the RSV1 /
# compressed-message machine track their accumulations through. Pure Python;
# B1-B7 self-consistency (totality, BROKEN absorption, agreement with the
# documented acceptance sets, the hazard corpus, composition, edge coverage,
# decoder cross-check).
utf8-model:
	python3 model/gen/check_utf8props.py

# The reassembly model's self-consistency (P1 wire close-code legitimacy,
# P2 terminal absorbing, table completeness, encoding round-trip) and that
# every committed trace is a faithful artifact of the model. Pure Python (no
# container); runs the shared boundary machine first (model depends on
# utf8-model). The Go trace replay runs in the normal suite (`make test`);
# only regeneration needs the container.
model: utf8-model
	python3 model/gen/check_props.py
	python3 model/gen/check_traces.py

# The MBT warning count: replay the committed traces and print the assessable
# summary line (the SHOULD/MAY divergences and their counts). Pure `go test`,
# no container. The gate enforces the NOTES.json allowlist; this just shows
# the count it is policing, so the divergences can be watched down to zero.
mbt-report:
	@go test ./ws/ -run TestMBTReassembly -v 2>&1 | \
		grep -E "MBT-WARNINGS:|NOTES.json|not accepted" | \
		sed 's/^[[:space:]]*mbt_test.go:[0-9]*: //' || true

# The close-handshake machine (doc/CLOSE-HANDSHAKE.md, model/gen/
# closehandshake.py): the RFC 6455 OPEN/CLOSING/CLOSED states over the 17
# close-frame body shapes. Same two-stage shape as `model`: this target is
# the container-free consistency check (the model's own P1-P6 properties plus
# trace-to-model faithfulness), and the Go runner replays the committed
# traces in the normal suite as TestMBTCloseHandshake.
close-model:
	python3 model/gen/check_closeprops.py
	python3 model/gen/check_closetraces.py

# The close-handshake MBT warning count, same purpose as mbt-report.
close-report:
	@go test ./ws/ -run TestMBTCloseHandshake -v 2>&1 | \
		grep -E "MBT-WARNINGS:|NOTES.json|not accepted" | \
		sed 's/^[[:space:]]*mbt_close_test.go:[0-9]*: //' || true

# Regenerate the committed close-handshake traces, cross-checked against the
# independent nuXmv encoding. Same determinism rule as mbt-gen.
close-mbt-gen: model-image
	@MBT_IMAGE=$(MBT_IMAGE) python3 model/gen/gen_closetraces.py ws/testdata/closehandshake
	@if git diff --quiet -- ws/testdata/closehandshake 2>/dev/null; then \
		echo "close-mbt-gen: committed traces unchanged"; \
	else \
		echo "close-mbt-gen: traces changed -- commit them"; git --no-pager diff --stat -- ws/testdata/closehandshake; exit 1; \
	fi

# The RSV1 / compressed-message machine (doc/DEFLATE-MACHINE.md,
# model/gen/deflate.py): RFC 7692 6's framing rules (RSV1 placement, the
# compressed context, decompressed UTF-8) on a negotiated connection, built
# on the shared RFC 3629 boundary machine. Same two-stage shape as `model`:
# this target is the container-free consistency check (the wire self-check
# W1-W5, the model's P1-P8/RX properties, trace-to-model faithfulness), and
# the Go runner replays the committed traces in the normal suite as
# TestMBTDeflate.
deflate-model:
	python3 model/gen/deflate.py
	python3 model/gen/check_deflprops.py
	python3 model/gen/check_defltraces.py

# The RSV1 machine's MBT warning count, same purpose as mbt-report: the RFC
# 7692 silences (decompression failure, decompressed size overflow) are the
# assessable SHOULD/MAY divergences.
defl-report:
	@go test ./ws/ -run TestMBTDeflate -v 2>&1 | \
		grep -E "MBT-WARNINGS:|NOTES.json|not accepted" | \
		sed 's/^[[:space:]]*mbt_deflate_test.go:[0-9]*: //' || true

# Regenerate the committed RSV1 traces, cross-checked against the
# independent nuXmv encoding. Same determinism rule as mbt-gen.
defl-gen: model-image
	@MBT_IMAGE=$(MBT_IMAGE) python3 model/gen/gen_defltraces.py ws/testdata/deflate
	@if git diff --quiet -- ws/testdata/deflate 2>/dev/null; then \
		echo "defl-gen: committed traces unchanged"; \
	else \
		echo "defl-gen: traces changed -- commit them"; git --no-pager diff --stat -- ws/testdata/deflate; exit 1; \
	fi

# The DEFLATE stream machine's container-free self-check (doc/
# DEFLATE-STREAM.md): the RFC 1951/7692 reference classifier against the
# RFC's own worked examples and tables, the 7.2.1 shape, and the
# implementation's committed decompression oracle. The Go side replays the
# exhaustive 1-2 byte table in the normal suite as TestDecompressStreamTable.
deflstream:
	python3 model/gen/check_deflstreamprops.py

# Regenerate the committed DEFLATE stream table; it must be deterministic
# (same rule as defl-gen).
deflstream-gen:
	@python3 model/gen/deflate_stream.py gen ws/testdata/deflstream/oracle.json 2
	@if git diff --quiet -- ws/testdata/deflstream 2>/dev/null; then \
		echo "deflstream-gen: committed table unchanged"; \
	else \
		echo "deflstream-gen: table changed -- commit it"; git --no-pager diff --stat -- ws/testdata/deflstream; exit 1; \
	fi

# The streaming DEFLATE state machine's container-free self-check
# (doc/DEFLATE-STREAM.md part 2): the byte-granular machine against the
# byte-level implementation model on every prefix of the committed
# exhaustive table and every committed oracle wire (outcome, output
# length, absorption, prefix-set soundness). The Go side replays the
# concrete frame traces as TestMBTDeflState.
deflstate:
	python3 model/gen/check_deflstateprops.py

# The state machine's coarse reachability cross-check: the 6-phase /
# capped-output SMV model against the independent nuXmv encoding, with
# the machine's observed transitions sound against the SMV edges and
# every (phase, output) pair reached in the machine witnessed in the
# model and vice versa. Needs the model container.
deflstate-model: model-image
	@MBT_IMAGE=$(MBT_IMAGE) python3 model/gen/gen_deflstatemodel.py

# Regenerate the committed state-machine traces; the expectations are
# recomputed from the reference classifier and the machine must agree
# (same determinism rule as defl-gen).
deflstate-gen:
	@python3 model/gen/gen_deflstatetraces.py ws/testdata/deflstate
	@if git diff --quiet -- ws/testdata/deflstate 2>/dev/null; then \
		echo "deflstate-gen: committed traces unchanged"; \
	else \
		echo "deflstate-gen: traces changed -- commit them"; git --no-pager diff --stat -- ws/testdata/deflstate; exit 1; \
	fi

# Three-artifact hygiene (AGENTS.md, doc/MODEL-HYGIENE.md): the RFC-correctness
# machines in model/gen/ are a standalone verification artifact, and the
# containment (model/cost/) and termination (model/live/) artifacts are modeled
# and ledgered separately, never borrowing each other's authority. Static
# checks only -- no model runs, no container -- so this is the cheapest target
# in the gate and it runs before the expensive model targets.
impl-model: ## R1: sweep M_R and M_I, the difference must be exactly the declared one
	@python3 model/impl/check_r1.py

model-hygiene:
	go run ./cmd/modelgate

# The deletion test, executed: copy the RFC artifact's own inputs (model/gen,
# ws/testdata, the recipes) to a scratch tree that never receives model/cost or
# model/live, and verify there. Opt-in rather than gated — it re-runs five model
# targets (minutes, Python only, no container) — while `model-hygiene` keeps the
# cheap static rule in the gate. A model that had quietly learned to read a cost
# counter or an assumption id fails here.
model-deletion:
	go run ./cmd/modelgate -deletion-test

# Re-baseline the RFC machines' attacker-visible frame alphabet (model/gen/
# AXES.json) after adding a class. A new class needs its
# `# axis <name> — RFC <section>` marker in the machine first, so the
# committed baseline diff is the record of a deliberate widening.
model-axes:
	go run ./cmd/modelgate -write-axes

# Containment (model/cost/): measure every accepted envelope in
# model/cost/LEDGER.json with deterministic counters -- never wall-clock. The
# test list comes from the ledger itself (modelgate -run-pattern), so an
# envelope cannot quietly lose its gate: if a named witness has been deleted the
# target fails instead of matching nothing, and with the ledger emptied it
# reports SKIPPED, which is the zero-envelope state rather than a pass.
cost:
	@pattern=$$(go run ./cmd/modelgate -run-pattern) || \
		{ echo "cost: the containment ledger names witnesses that cannot be run"; exit 1; }; \
	if [ -z "$$pattern" ]; then \
		echo "cost: SKIPPED (no envelopes in model/cost/LEDGER.json yet)"; \
	else \
		echo "cost: measuring $$pattern"; \
		go test -count=1 -run "$$pattern" ./ws/; \
	fi
	@if ls ws/testdata/cost/*.json >/dev/null 2>&1; then \
		python3 model/cost/check_costprops.py; \
	fi

cost-gen:
	@echo "cost-gen: SKIPPED (no witness generator yet; see model/cost/README.md)"

# Termination (model/live/): verdicts proved under the assumptions in
# model/live/ASSUMPTIONS.json. No trace replay and no `go test` here: a finite
# observation can demonstrate that a run finished but never that it must.
live:
	@if ls model/live/*props.py >/dev/null 2>&1; then \
		for f in model/live/*props.py; do python3 "$$f" || exit 1; done; \
	else \
		echo "live: SKIPPED (no properties; see model/live/README.md)"; \
	fi

# Build the model container (nuXmv). Rebuild only when model/Containerfile
# changes, not when the model does (the model is mounted at run time).
model-image:
	podman build -t $(MBT_IMAGE) model/

# Build the Python `websockets` peer container (the doc/COMPATIBILITY.md
# matrix row). Rebuild only when e2e/Containerfile changes — i.e. when the
# pin changes, not when the interop scripts do (e2e/ is mounted at run
# time). The e2e target builds it before the Go suite, whose websockets
# legs read the image through WEBPY_IMAGE.
e2e-image:
	podman build -t $(WEBPY_IMAGE) e2e/

# Regenerate the committed traces from the model: minimal frame sequences by
# BFS over the machine, cross-checked for reachability against the
# independent nuXmv encoding. Fails if the committed traces would change
# without a clean working tree (regeneration must be deterministic).
mbt-gen: model-image
	@MBT_IMAGE=$(MBT_IMAGE) python3 model/gen/gen_traces.py ws/testdata/mbt
	@if git diff --quiet -- ws/testdata/mbt 2>/dev/null; then \
		echo "mbt-gen: committed traces unchanged"; \
	else \
		echo "mbt-gen: traces changed -- commit them"; git --no-pager diff --stat -- ws/testdata/mbt; exit 1; \
	fi

# Multi-toolchain check: on the oldest supported Go (go.mod's floor — the
# test suite uses testing/synctest, new in 1.25; ws.go vendored by copying
# works on older Go, since it compiles under the vendoring project's own
# go.mod) and on each newer release we test with, the whole module must
# build, vet, and pass the ws unit suite AND the Go e2e suite (mTLS + Node
# interop) under the race detector. The Playwright browser half is deliberately not
# repeated per toolchain — browsers exercise the protocol, not the Go
# runtime, so it runs once on the default toolchain via the e2e target.
# Toolchains download on first use.
TOOLCHAINS ?= go1.25.0 go1.26.0 go1.27.1
multiver: e2e-image
	@for tc in $(TOOLCHAINS); do \
		echo "multiver: $$tc"; \
		GOTOOLCHAIN=$$tc go build ./... && \
		GOTOOLCHAIN=$$tc go vet ./ws ./e2e ./cmd/... && \
		GOTOOLCHAIN=$$tc go test -race -count=1 ./ws && \
		GOTOOLCHAIN=$$tc go test -race -count=1 ./e2e || exit 1; \
	done

# Full end-to-end: Go mTLS/interop test plus the Playwright suite
# (Firefox + Chromium) against the real demo binary. npm test runs the
# setup pretest (certgen + demo build, which playwright.config.ts's
# webServer expects at ./.bin/demo) before the browser suite; npm ci is
# idempotent and cheap when node_modules is current.
e2e: e2e-image
	go test -race ./e2e/
	cd e2e && npm ci && npm test

# Extended-CONNECT (RFC 8441 / RFC 9220) transports, each in its own module
# so the root go.mod stays dependency-free (the multiver gate must still build
# on go1.25.0). e2e-h2 drives a real x/net/http2 server: the stdlib HTTP/2
# client only supports the :protocol pseudo-header on Go 1.27 (issue #53208),
# where x/net/http2 delegates to it, so the client runs on the go1.26
# toolchain, which still ships x/net's own transport, with http2xconnect=1
# (read at package init). e2e-h3 drives a real quic-go HTTP/3 server, which has
# its own extended-CONNECT implementation and runs on the default toolchain.
e2e-h2:
	cd e2e/h2 && GOTOOLCHAIN=go1.26.0 GODEBUG=http2xconnect=1 go test -race -count=1 .
e2e-h3:
	cd e2e/h3 && go test -race -count=1 .
e2e-connect: e2e-h2 e2e-h3

certgen:
	go run ./cmd/certgen -dir e2e/certs

demo: certgen
	go run ./cmd/demo
