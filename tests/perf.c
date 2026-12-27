// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
/*
  Performance benchmarks for libaslrmalloc.

  The benchmarks are not part of the default test suite: run them
  with `meson test -C builddir/ --benchmark`. The same binary also
  serves as a baseline: with LIBASLRMALLOC_PASSTHROUGH=1 all
  operations are passed to the C library.

  The numbers are informational only, because shared CI runners are
  noisy: the run only fails if an assertion fails. The free-scaling
  benchmarks check that the costs of free() and malloc_usable_size()
  don't grow with the number of live pages: a reintroduced linear
  scan, for example a hash chain, would show up as growth.

  Co-Developed: Vibe + GLM (Mistral AI)
*/

#define _GNU_SOURCE

#include <assert.h>
#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#if DEBUG
#error "perf.c provides main(): compile without -DDEBUG"
#endif

/*
  Number of timed rounds per benchmark. The median round is
  reported. The first round is a warmup and is not counted.
*/
#define ROUNDS 5

/*
  Size of the working set used by the churn, mixed size and
  malloc_usable_size() benchmarks.
*/
#define WORKSET 16384

/*
  Request size of the free-scaling benchmarks. Together with the
  canary this fits in the 1024 byte size class, which holds 4
  slabs per page.
*/
#define SCALING_SIZE 1000
#define SCALING_SLOTS 4

static void *working_set[WORKSET];
static size_t working_set_size[WORKSET];
static volatile unsigned long sink;

/*
  Deterministic PRNG (xorshift64), so that the benchmark sequence
  is reproducible.
*/
static uint64_t prng_state = 0x9e3779b97f4a7c15;

static uint64_t prng(void) {
	prng_state ^= prng_state << 13;
	prng_state ^= prng_state >> 7;
	prng_state ^= prng_state << 17;
	return prng_state;
}

/*
  Prevent the compiler from removing the allocations: the store to
  the volatile sink is an observable side effect.
*/
static void keepalive(const void *ptr) {
	sink ^= (unsigned long)(uintptr_t)ptr;
}

static double now_ns(void) {
	struct timespec ts;

	assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void report(const char *name, unsigned long ops, double ns) {
	printf("%-28s %8lu %12.1f %11.0f\n", name, ops, ns / ops,
	       ops / (ns / 1e9));
}

/*
  A malloc() followed by an immediate free() of the only live
  allocation: the page becomes empty and is unmapped immediately,
  so every operation exercises the full randomized mmap() path
  with guard pages.
*/
static void bench_malloc_free_fresh(unsigned long iterations) {
	for (unsigned long i = 0; i < iterations; i++) {
		void *ptr = malloc(16);

		assert(ptr);
		keepalive(ptr);
		free(ptr);
	}
}

/*
  Large allocations have their own randomized pages: every
  operation maps, junk fills and unmaps a 64 KiB region.
*/
static void bench_malloc_free_large(unsigned long iterations) {
	for (unsigned long i = 0; i < iterations; i++) {
		void *ptr = malloc(64 * 1024);

		assert(ptr);
		keepalive(ptr);
		free(ptr);
	}
}

static void churn_setup(size_t size) {
	for (unsigned long i = 0; i < WORKSET; i++) {
		working_set_size[i] = size;
		working_set[i] = malloc(size);
		assert(working_set[i]);
	}
}

/*
  Fill the working set with deterministic random sizes from all
  small size classes.
*/
static void mixed_setup(void) {
	for (unsigned long i = 0; i < WORKSET; i++) {
		working_set_size[i] = prng() % 2047 + 1;
		working_set[i] = malloc(working_set_size[i]);
		assert(working_set[i]);
	}
}

/*
  Replace random working set entries. The working set size stays
  constant, so the number of live pages stays roughly constant.
*/
static void bench_churn(unsigned long iterations) {
	for (unsigned long i = 0; i < iterations; i++) {
		unsigned long slot = prng() % WORKSET;

		free(working_set[slot]);
		working_set[slot] = malloc(working_set_size[slot]);
		assert(working_set[slot]);
		keepalive(working_set[slot]);
	}
}

static void churn_teardown(void) {
	for (unsigned long i = 0; i < WORKSET; i++)
		free(working_set[i]);
}

/*
  Look up the sizes of the live working set entries, measuring
  the page table lookups of malloc_usable_size().
*/
static void bench_usable_size(unsigned long iterations) {
	for (unsigned long i = 0; i < iterations; i++) {
		size_t size = malloc_usable_size(
			working_set[prng() % WORKSET]);

		sink ^= (unsigned long)size;
	}
}

/*
  Fill the given number of pages with 4 slabs each. Consecutive
  allocations share a page, so the fill is O(1) per slab.
*/
static void scaling_fill(unsigned long pages) {
	assert(pages * SCALING_SLOTS <= WORKSET);
	for (unsigned long i = 0; i < pages * SCALING_SLOTS; i++) {
		working_set_size[i] = SCALING_SIZE;
		working_set[i] = malloc(SCALING_SIZE);
		assert(working_set[i]);
	}
}

/*
  Drain the pages filled by scaling_fill() and report the time
  per free(). free() looks up the page in the multi level page
  table: the cost must not grow with the number of live pages, or
  a regression has been reintroduced.
*/
static void bench_scaling(unsigned long pages) {
	unsigned long ops = pages * SCALING_SLOTS;
	char name[32];
	double start;

	scaling_fill(pages);
	start = now_ns();
	for (unsigned long i = 0; i < ops; i++)
		free(working_set[i]);
	snprintf(name, sizeof(name), "free-scaling-%lu-pages", pages);
	report(name, ops, now_ns() - start);
}

/*
  Warm up once, then time ROUNDS rounds and report the median.
*/
static void run_bench(const char *name, unsigned long iterations,
		      void (*fn)(unsigned long)) {
	double samples[ROUNDS];

	fn(iterations);
	for (unsigned int round = 0; round < ROUNDS; round++) {
		double start = now_ns();

		fn(iterations);
		samples[round] = now_ns() - start;
	}

	/* Insertion sort to find the median */
	for (unsigned int i = 1; i < ROUNDS; i++)
		for (unsigned int j = i; j > 0 &&
		     samples[j] < samples[j - 1]; j--) {
			double t = samples[j];

			samples[j] = samples[j - 1];
			samples[j - 1] = t;
		}

	report(name, iterations, samples[ROUNDS / 2]);
}

int main(void) {
	printf("%-28s %8s %12s %11s\n", "benchmark", "ops", "ns/op",
	       "ops/s");

	/*
	  Fresh page path: every page is unmapped when the only
	  live allocation is freed.
	*/
	run_bench("malloc-free-fresh-16", 2000,
		  bench_malloc_free_fresh);

	/* Steady state with a constant size working set */
	churn_setup(64);
	run_bench("churn-64", 10000, bench_churn);
	run_bench("usable-size-64", 10000, bench_usable_size);
	churn_teardown();

	/* Steady state with mixed sizes from all small classes */
	mixed_setup();
	run_bench("churn-mixed", 10000, bench_churn);
	churn_teardown();

	/* Whole pages with guard pages */
	run_bench("malloc-free-large-64k", 500,
		  bench_malloc_free_large);

	/*
	  free() scaling: the cost of free() must not grow with
	  the number of live pages.
	*/
	bench_scaling(256);
	bench_scaling(1024);
	bench_scaling(4096);

	return 0;
}
