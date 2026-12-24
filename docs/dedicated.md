# Dedicated offline measurement

Use a separate, operator-controlled Linux x86_64 host. Do not register an
internal runner with a pull request or transfer secrets. This routine does
not change kernel settings, reserve hardware, install dependencies, repeat
experiments or approve a release. It fails closed if telemetry is missing.

## Stage before disconnecting

1. Obtain a clean checkout at the exact reviewed SHA with no target directory.
   Obtain timers and bindings ZIPs from that same workflow run and attempt.
   Verify both digests against independently trusted Actions artifact metadata.
   Name them timers.zip and bindings.zip next to the plan **outside** the checkout.
2. Stage Python 3.12.3 with the exact tests/reference.lock versions in a clean
   virtual environment, OpenJDK 17.0.21.1 on PATH, Git, Bash, taskset,
   libseccomp2 and a clean, separate reference checkout at
   7c6eb78437be996e15adb8716e23d187387dc518. No downloads take place at run time.
3. Reserve the core and its online SMT siblings via Linux CPU isolation.
   Move IRQs and other work off them. Use a different observer core. Fix
   scaling_min_freq and scaling_max_freq to the same supported kHz, stabilize
   power and temperature, record that policy and choose the thermal ceiling
   in advance. Require readable cpufreq, thermal zones, /proc/interrupts,
   /proc/stat and cgroup v2 cpu.stat. Disconnect networking and bring every
   non-loopback interface down. Check manually for services pinned to the
   isolated core. A passing preflight alone cannot prove exclusive ownership.
4. Save plan.json before the run, with full hashes and numeric identifiers.
   The CPU, frequency and temperature below are examples. Retain the plan
   digest separately with the trusted run metadata. Never rewrite a plan to
   accept samples. Do not inherit untrusted Python paths or Java options.

```json
{"revision":"FULL_GIT_SHA","run":1,"attempt":1,"timers":"TIMERS_ZIP_SHA256","bindings":"BINDINGS_ZIP_SHA256","cpu":2,"observer":0,"khz":3000000,"max_mC":80000}
```

## Run once

Set PLAN and REF to absolute paths and DIGEST to the approved plan hash.
From the fresh checkout with the offline environment active run

```sh
python3 -B ci/dedicated.py check "$PLAN" "$DIGEST" "$REF"
python3 -B ci/dedicated.py run "$PLAN" "$DIGEST" "$REF"
```

Run only after check succeeds. A pre-existing target prevents accidental
resampling. The observer logs frequency, temperature, IRQ counts, steal,
throttling and sibling load every second. CPU reservation and power policy
are operator responsibilities. The process filter denies network sockets.
Keep the entire target even after errors, including partial runs. Do not
discard noisy measurements. Preserve the plan, return code, hashes of
receipt.json and the original files outside the machine for review.
Treat local logs as private and inspect them before sharing.

## Recompute

```sh
python3 -B ci/dedicated.py verify "$PLAN" "$DIGEST" "$REF" --results /absolute/path/to/target
```

Verify the externally retained receipt hash first. The receipt gives integrity
checks, not a trusted signature. The verifier checks revisions and binaries,
monitor coverage, all 108 paired processes, six balanced orders at both sample
sizes, 60 cross-runtime CVs and separate diagnostic cohorts. All three paired
series must pass and every CV must be at most 10%. A nonzero result blocks
acceptance. Keep the 100 and 1200 warmup scheduling controls with and without
schedstat, compiler and GC counters and separate CPU/wall Rust diagnostics.
Neither diagnostic samples nor local receipts substitute for an anchored CI
report. Physical Android remains a separate measurement.

### Reading the Rust tail diagnostics

For each of three paired series, the log prints all twelve A/A processes in
pair order. Each list counts wall times strictly above that process's p99 in
ten consecutive blocks of 500 pages. Ties at the threshold can reduce the
sum. Preemption and fault counts cover the entire process, including warmup.
They cannot identify the cause of an individual slow page.

After scoring, six additional baseline processes use the paired workload
of 500 warmup and 5,000 measured pages with the same digest. The separate
cross trace retains 100 warmup and 1,000 measured pages. The validator
rejects traces exchanged between these protocols. Wall and thread CPU
quantiles are computed independently. Switch and fault counts refer to the
slowest one percent by wall time, 300 observations for paired and 60 for
cross. Counter reads bracket a slightly wider interval than wall timing.
This later cohort cannot reconstruct a previous stall. It never replaces
a primary series or changes the 10% limit.

The paired diagnostic run at 04a9f5b saw 14,182 minor faults inside
measured calls in each of six processes. The 36 uninstrumented A/A
processes saw 320–324 each over their entire lifetime. The diagnostic
trace grew on the heap during measurement. Its buffer is now allocated
and touched before warmup. Check the six measured minor and major fault
totals against the whole-process controls before attributing a tail to
paging. These intervals differ and neither identifies individual causes
in an uninstrumented run.
