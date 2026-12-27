# Performance

<!-- Co-Developed: Vibe + GLM (Mistral AI) -->

libaslrmalloc prioritizes address space randomization over performance, but the costs of the
allocation functions should not grow with the number of live pages: a program allocating and
freeing memory all day should not get slower as the process accumulates pages. The recent
changes removed the last operations which scaled with the number of live pages from the hot
paths; this document describes the benchmark methodology and the measured results.

## Benchmarks

The benchmarks are in `tests/perf.c` and are not run by the default `meson test`:

```
meson test -C builddir --benchmark
```

The suite runs twice: the second time with `LIBASLRMALLOC_PASSTHROUGH=1`, which makes the
same binary delegate to libc. This provides a baseline with the same process and the same
benchmark code, separating allocator costs from benchmark framework noise. Each benchmark
reports the median of 5 rounds after a warmup round, and only assertion failures fail the run.

The benchmarks measure:

- `malloc-free-fresh-16`: a small allocation which needs a new page, and its free
- `churn-64`, `churn-mixed`: repeated small allocations and frees of one or mixed sizes
- `usable-size-64`: `malloc_usable_size()` of a small allocation
- `malloc-free-large-64k`: a large (page granular) allocation and its free
- `free-scaling-256/1024/4096-pages`: `free()` with a growing number of live pages

The CI benchmark job builds with `-O0` (the debug default); production builds will differ.

## Hot path changes

Four commits removed the operations scaling with the number of live pages:

1. **Add performance benchmarks**: the suite described above.
2. **Speed up small allocation slab search**: per size class lists of pages with free slabs,
   so `malloc()` no longer scans (nearly) full pages for a free slot.
3. **Replace malloc hash tables with multi level page tables**: `free()` and
   `malloc_usable_size()` find the page of a pointer with a few table lookups instead of
   scanning hash chains, and the size class is stored in the page table entry.
4. **Speed up freeing of page table entries**: the pages of the first internal slab pool are
   managed by the entry in their last slot, so freeing a page table entry is constant time,
   and the pool pages are in doubly linked lists for constant time removal.

## Results

ns/op medians from the CI benchmark job (clean `-O0` builds). Values marked \* are within the
runner-to-runner noise band described below. A dash means the code path was unchanged.

| Benchmark | Hash tables | + Free slab lists | + Multi level tree | + O(1) pool free |
| --- | ---: | ---: | ---: | ---: |
| churn-64 | 49400 | 1180 | 887 | 790 |
| churn-mixed | 38000 | 1980 | 1648 | 1944 \* |
| usable-size-64 | 54 | - | 27.4 | 29.9 \* |
| free-scaling-256-pages | 3200 | - | 2571 | 3097 \* |
| free-scaling-1024-pages | 3600 | - | 2991 | 3109 \* |
| free-scaling-4096-pages | 4300 | - | 4037 | 3605 |
| malloc-free-fresh-16 | 31000 | - | 40473 \* | 32676 \* |
| malloc-free-large-64k | 45000 | - | 51993 \* | 42857 \* |

Headline changes:

- `malloc()` of a small slab is over 60x faster (churn-64, 49.4 µs to 0.79 µs): the old
  allocation scanned pages for a single free slot, now the free slabs lists lead directly to
  a page with space.
- `malloc_usable_size()` is about 2x faster (54 ns to about 27-30 ns).
- `free()` is nearly independent of the number of live pages. Normalizing each CI run to
  its own 256 pages measurement, the growth of `free()` cost from 256 to 4096 live pages
  (16x the pages) is:

| Version | 256 | 1024 | 4096 pages |
| --- | ---: | ---: | ---: |
| Hash tables | 100% | 113% | 134% |
| + Multi level tree | 100% | 116% | 157% \* |
| + O(1) pool free | 100% | 100% | 116% |

The residual 16% growth matches the same measurement against the libc baseline, i.e. cache
and TLB pressure of touching more pages, not algorithmic cost.

## Design trade

Mapping or unmapping a page now also updates the multi level page table, paying for the
table insert or delete with the expansion or collapsing of the middle tables. Page
lifecycle operations may thus cost a few microseconds more, in exchange for `malloc()`,
`free()` and `malloc_usable_size()` having no operation that grows with the number of live
pages.

## Measurement caveats

The GitHub Actions runners have a large run-to-run variance: the libc baseline of the same
binary moved by up to a third between runs, and `usable-size-64` (whose code path the last
two commits do not touch) by 9%. Deltas within that band are noise. The reliable comparisons
are large multi-era deltas and within-run shapes such as the normalized table above. The
absolute numbers will also vary by machine and compiler flags; the tables are a snapshot
from the CI benchmark job (December 2026), kept mainly to show the effects of the structural
changes.

## Remaining known costs

- The search of a free page table slot in `pagetable_new()` still scans the pages of the
  internal pools. It only runs when a new page is mapped, not per allocation, and could get
  a list of pages with free slots like the free slabs lists (noted in `DESIGN.md`).
- `sweep_page()` verifies the canaries and patterns of the whole page on every `free()`:
  constant per page work, by design.
- Every page address is randomized with `getrandom()`, every mapping is surrounded by guard
  pages and freed memory is immediately unmapped: per page costs which dominate the
  absolute numbers, by design.
