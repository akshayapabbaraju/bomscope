# One full study run: make bench-up corpus run
RESULTS ?= results/$(shell date +%Y-%m-%d)
GO      ?= go

.PHONY: build test vet corpus bench-up bench-down ingest collect report run clean

build:
	$(GO) build -o bomscope ./cmd/bomscope

test:
	$(GO) vet ./...
	$(GO) test -race ./...

# Pull the images, save them as tars and generate all SBOMs (resumes).
corpus: build
	./bomscope corpus check
	./bomscope generate

bench-up:
	bench/up.sh

bench-down:
	bench/down.sh

# Stage the SBOMs into the BOMHort layout and start the ingestion watcher.
ingest: build
	./bomscope stage
	bench/ingest.sh

collect: build
	./bomscope collect -out $(RESULTS)

report: build
	./bomscope report $(RESULTS)

run: ingest collect report

clean:
	rm -f bomscope
