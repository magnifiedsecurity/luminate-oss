# Detection and gateway performance

These local, synthetic benchmarks ran on a Linux amd64 host with an AMD
Ryzen 7 3700X, Go 1.26.8 and `GOMAXPROCS=16`.

## End-to-end gateway

The benchmark sends a roughly 4 KiB JSON prompt containing repeated meeting
notes to a loopback HTTP gateway and a short JSON response back from a stub
provider. All 116 built-ins are enabled. The gateway uses buffered enforcement,
masked evidence, warm policies and durable journal writes in both directions.
The table shows the range across two 500-request runs.

| Clients | Requests/s | Median latency | p95 latency |
|---:|---:|---:|---:|
| 10 | 6,487–9,756 | 0.85–1.45 ms | 1.88–2.44 ms |
| 50 | 6,972–7,101 | 4.68–6.00 ms | 16.20–27.79 ms |

A separate 10,000-request run with 50 clients reached **5,276 requests/s**
with 11.57 ms median and 16.89 ms p95. It exercised journal retention and
compaction. No requests failed and the writer rejected no inspections.
This short run does not measure sustained production capacity.

The harness bypasses listener authentication and rate limiting. It excludes
TLS, the public network and model inference. Public defaults remain 50 requests/s
per client IP with a burst of 100. Actual client latency also includes the time
to generate the entire response when buffering is enabled.

## Detection alone

These benchmarks measure candidate selection and regex matching per direction.
They exclude decoding, contextual validation, evidence generation, persistence
and HTTP. Results span two runs. The inputs are defined in
[`prefilter_test.go`](internal/engine/prefilter_test.go).

| Workload | Enabled rules | Time per scan |
|---|---:|---:|
| 4 KiB repeated ordinary text | 116 | 41–47 µs |
| Same text with a prompt injection phrase | 116 | 1.33 ms |
| Same text with one custom match among 100 custom patterns | 216 | 198–211 µs |
| 66 KiB repeated plain text | 116 | 2.99–3.14 ms |
| Go code review using this repository's main.go | 116 | 8.50–8.55 ms |

Code contains many identifiers and delimiters that satisfy partial rule
conditions. It required 22 full regex evaluations per scan in this test.
The ordinary text required zero. Broad expressions, long code prompts,
large tool results and many findings can be considerably slower.

## Large code requests and dashboard filters

On the same CPU with Go 1.26.12 and `GOMAXPROCS=16`, a 1 MiB synthetic code
review took 5.26 s per inspection with serial scanning and 1.02 s with bounded
parallel scanning. This benchmark includes the production profile and journal
writes. It excludes HTTP, JSON decoding and model generation. The short runs
used two serial inspections and three parallel inspections.

For inputs of at least 32 KiB, each engine shares up to seven helper workers
across inspections. Each regex sees the full input. The caller consumes
results in rule order. This trades more CPU during an individual scan for
lower latency when cores are available.

Filtering a synthetic dashboard journal with 64 large JSON previews took
101 ms per request before caching and 0.88 ms with an unchanged, warm snapshot.
This measures server-side filtering and rendering. First loads and changes to
traffic, reviews or rules still require a rebuild. The dashboard checks file
identity, size, mode and modification time on each request and refreshes the
timeline at UTC midnight.

## Run the benchmarks

```bash
go test ./internal/proxy -run '^$' \
  -bench 'BenchmarkSwarmGateway/clients_(10|50)$' -benchtime=500x -benchmem -count=2
go test ./internal/proxy -run '^$' \
  -bench 'BenchmarkSwarmGateway/clients_50$' -benchtime=10000x -benchmem
go test ./internal/engine -run '^$' \
  -bench 'Benchmark(Custom)?Detection$' -count=2 -benchmem
go test ./internal/engine -run '^$' \
  -bench '^BenchmarkFullInspection$' -benchtime=3x -benchmem
go test ./internal/dashboard -run '^$' \
  -bench '^BenchmarkDashboardNavigation$' -benchtime=50x -benchmem
```

## How the gateway reduces latency

- Each provider compiles an immutable policy before accepting traffic. Edits
  reuse unchanged expressions. The engine checks policy and feedback file
  metadata on every inspection and rejects invalid edits in enforcement mode.
- One pass records short character sequences and maximum digit and token
  runs. The prefilter derives necessary conditions from Go's regex syntax tree.
  Optional expressions cannot exclude a match. If an alternative has no safe
  condition, the filter permits it. Every candidate runs through the original
  regular expression on the original inspection text.
- Requests reuse their inspection parse for model, session and stream metadata.
  SSE and NDJSON are reassembled before matching. Masking and wire redaction
  use ordered ranges to avoid searching every span for each finding.
- The writer commits immediately and batches pending entries during concurrent
  traffic. It keeps one chronological history and evicts expired records
  incrementally. Callers still wait for disk sync. Each provider supports
  one gateway writer, up to 256 pending inspections or 16 MiB of encoded records,
  and batches of up to 32 records or 8 MiB.

Before changing public limits, benchmark actual traffic and storage on the
deployment hardware. Measure time to first byte, p95 and p99 latency, memory,
CPU and audit errors with representative prompts, responses and custom rules.
The per-provider inspection limit does not bound all connections or buffered
bodies. Keep enforcement buffered whenever blocked content must stay private.
