# CPU performance workloads

This suite is a deterministic local engineering benchmark, not a service-level objective or privacy
result. It measures one 10,000-row CSV fingerprint, one 100-file directory manifest, and one
verification-plus-policy evaluation. Each workload is warmed once and measured three times with
`time.perf_counter`; peak memory is Python allocation memory from `tracemalloc`, not whole-process
resident memory.

Reproduce it on target hardware:

```bash
python -m benchmarks.performance.runner \
  --output benchmarks/performance/results/latest.json \
  --rows 10000 --directory-files 100 --repetitions 3
```

The checked Windows/Python 3.13 run on 2026-12-16 recorded median wall times of approximately 18 ms
for the CSV, 117 ms for the directory, and 38 ms for verification plus policy evaluation. Those
numbers are environment-specific. The JSON artifact contains exact parameters, min/median/max,
traced peak memory, input sizes, and environment. Large-file scaling, network stores, concurrency,
and remote trust/revocation are not represented.
