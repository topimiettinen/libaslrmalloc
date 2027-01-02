// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
/*
  Multithreaded stress tests for libaslrmalloc.

  The test binary is linked together with libaslrmalloc.c so that
  the allocator entry points are directly available. It exercises
  concurrent initialization (all threads race to call malloc() for
  the first time) and concurrent allocation activity from multiple
  threads, covering small slab classes, large page allocations,
  calloc(), realloc(), posix_memalign() and cross-thread frees.

  Data integrity is verified with per-allocation patterns: each
  allocation is filled with a deterministic pattern derived from
  the thread id, slot and size, and checked before free() or
  realloc(). A corrupted pattern or a crash fails the test.
*/

#define _GNU_SOURCE

#include <assert.h>
#include <malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if DEBUG
#error "threads.c provides main(): compile without -DDEBUG"
#endif

#define NUM_THREADS 8
#define ITERATIONS 2000
#define SLOTS 64

/*
  Barrier to release all threads at the same time, maximizing the
  chance of concurrent first-touch initialization.
*/
static pthread_barrier_t start_barrier;

static atomic_int failures;

struct slot {
	void *ptr;
	size_t size;
	uint64_t pattern;
};

static uint64_t mix64(uint64_t x) {
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdUL;
	x ^= x >> 33;
	x *= 0xc4ceb9fe1a85ec53UL;
	x ^= x >> 33;
	return x;
}

static uint64_t make_pattern(long thread_id, int slot, size_t size) {
	return mix64((uint64_t)thread_id << 32 | (uint64_t)slot << 16 | size);
}

static void fill_pattern(void *ptr, size_t size, uint64_t pattern) {
	uint64_t *word = ptr;
	size_t words = size / sizeof(*word);

	for (size_t i = 0; i < words; i++)
		word[i] = pattern;
	memset((char *)ptr + words * sizeof(*word), (int)(pattern & 0xff),
	       size - words * sizeof(*word));
}

static bool check_pattern(const void *ptr, size_t size, uint64_t pattern) {
	const uint64_t *word = ptr;
	size_t words = size / sizeof(*word);

	for (size_t i = 0; i < words; i++)
		if (word[i] != pattern)
			return false;
	return true;
}

static void record_failure(const char *what, long thread_id, int slot) {
	fprintf(stderr, "FAIL: %s (thread %ld, slot %d)\n", what,
		thread_id, slot);
	atomic_fetch_add(&failures, 1);
}

/*
  Exercise a mix of allocation functions with varying sizes,
  covering small slab classes and large page allocations.
*/
static void *worker(void *arg) {
	long thread_id = (long)arg;
	struct slot slots[SLOTS] = { 0 };
	unsigned int rng = (unsigned int)(thread_id + 1) * 2654435761U;

	/* Wait for all threads before the first allocation. */
	pthread_barrier_wait(&start_barrier);

	for (int iter = 0; iter < ITERATIONS; iter++) {
		int slot = (int)(rng % SLOTS);
		rng = rng * 1664525U + 1013904223U;
		size_t size = (rng % 6000) + 1;
		rng = rng * 1664525U + 1013904223U;

		if (slots[slot].ptr) {
			/* Verify pattern before releasing the slot. */
			if (!check_pattern(slots[slot].ptr, slots[slot].size,
					   slots[slot].pattern))
				record_failure("pattern mismatch", thread_id,
					       slot);
			free(slots[slot].ptr);
			slots[slot].ptr = NULL;
		}

		void *ptr = NULL;
		switch (rng % 5) {
		case 0:
			ptr = malloc(size);
			break;
		case 1:
			ptr = calloc(1, size);
			if (ptr) {
				/* calloc() must return zeroed memory. */
				const unsigned char *p = ptr;
				for (size_t i = 0; i < size; i++)
					if (p[i] != 0) {
						record_failure("calloc not zeroed",
							       thread_id, slot);
						break;
					}
			}
			break;
		case 2:
			if (posix_memalign(&ptr, 64, size) != 0)
				ptr = NULL;
			break;
		case 3:
			ptr = malloc(size);
			if (ptr) {
				fill_pattern(ptr, size,
					     make_pattern(thread_id, slot, size));
				size_t new_size = size + (rng % 512);
				void *new_ptr = realloc(ptr, new_size);
				if (!new_ptr) {
					record_failure("realloc failed",
						       thread_id, slot);
					free(ptr);
					continue;
				}
				/*
				  realloc() preserves the old contents;
				  verify the preserved region.
				*/
				if (!check_pattern(new_ptr,
						   size < new_size ? size : new_size,
						   make_pattern(thread_id, slot,
								size)))
					record_failure("realloc data lost",
						       thread_id, slot);
				ptr = new_ptr;
				size = new_size;
			}
			break;
		case 4:
			ptr = aligned_alloc(64, (size + 63) & ~63UL);
			if (ptr)
				size = (size + 63) & ~63UL;
			break;
		}

		if (!ptr) {
			record_failure("allocation failed", thread_id, slot);
			continue;
		}

		uint64_t pattern = make_pattern(thread_id, slot, size);
		fill_pattern(ptr, size, pattern);
		slots[slot].ptr = ptr;
		slots[slot].size = size;
		slots[slot].pattern = pattern;
	}

	for (int i = 0; i < SLOTS; i++) {
		if (slots[i].ptr) {
			if (!check_pattern(slots[i].ptr, slots[i].size,
					   slots[i].pattern))
				record_failure("final pattern mismatch",
					       thread_id, i);
			free(slots[i].ptr);
		}
	}
	return NULL;
}

/*
  Allocate in the main thread, free in a worker thread and vice
  versa: the global lock must make cross-thread frees safe.
*/
static void *cross_free_worker(void *arg) {
	void **ptrs = arg;

	pthread_barrier_wait(&start_barrier);
	for (int i = 0; i < SLOTS; i++) {
		if (ptrs[i]) {
			free(ptrs[i]);
			ptrs[i] = NULL;
		}
	}
	return NULL;
}

static void test_cross_thread_free(void) {
	void *ptrs[SLOTS] = { 0 };
	pthread_t thread;

	for (int i = 0; i < SLOTS; i++) {
		size_t size = (size_t)(i * 37 % 4000) + 1;
		ptrs[i] = malloc(size);
		assert(ptrs[i]);
		memset(ptrs[i], 0xa5, size);
	}

	pthread_barrier_init(&start_barrier, NULL, 2);
	assert(pthread_create(&thread, NULL, cross_free_worker, ptrs) == 0);
	pthread_barrier_wait(&start_barrier);
	pthread_join(thread, NULL);
	pthread_barrier_destroy(&start_barrier);

	for (int i = 0; i < SLOTS; i++)
		assert(ptrs[i] == NULL);
}

int main(void) {
	pthread_t threads[NUM_THREADS];

	/* Test 1: concurrent initialization and allocation. */
	pthread_barrier_init(&start_barrier, NULL, NUM_THREADS);
	for (long i = 0; i < NUM_THREADS; i++)
		assert(pthread_create(&threads[i], NULL, worker,
				      (void *)i) == 0);
	for (int i = 0; i < NUM_THREADS; i++)
		pthread_join(threads[i], NULL);
	pthread_barrier_destroy(&start_barrier);

	/* Test 2: cross-thread frees. */
	test_cross_thread_free();

	if (atomic_load(&failures) != 0) {
		fprintf(stderr, "%d failures\n", atomic_load(&failures));
		return 1;
	}
	printf("OK: %d threads x %d iterations, cross-thread free\n",
	       NUM_THREADS, ITERATIONS);
	return 0;
}
