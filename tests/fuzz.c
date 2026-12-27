// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
/*
  Fuzzing harness for libaslrmalloc.

  The target is built with the allocator symbols renamed to xmalloc()
  and friends, the same convention as the DEBUG self test builds, so
  that the fuzzing engine and the sanitizer runtimes keep their own
  memory allocation functions. The input is interpreted as a stream
  of 4 byte instructions:

    [op:3 | size flavor:2 | flags:3] [slot] [size lo] [size hi]

  The instructions drive the allocator through a table of 256
  pointer slots. The oracle is the library's own hardening: each
  allocation is filled with a slot specific pattern at both ends,
  which is verified before free() and after realloc() (limited to
  the region realloc() preserves), usable sizes must cover the
  requested size and stay constant, and calloc() must return zeroed
  memory. Freed memory is unmapped immediately, so references to it
  crash. A violated assertion aborts the process, which the fuzzing
  engine records as a crash.

  With -DSTANDALONE the file provides main(), running a fixed seed
  pseudo random input sequence: a regression then fails the test
  suite. Otherwise LLVMFuzzerTestOneInput() below is the libFuzzer
  entry point.

  Co-Developed: Vibe + GLM (Mistral AI)
*/

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#if DEBUG
#error "fuzz.c links the production allocator: compile without -DDEBUG"
#endif

/*
  Renamed allocator entry points. The meson build compiles
  libaslrmalloc.c with the same renames.
*/
void *xmalloc(size_t size);
size_t xmalloc_usable_size(void *ptr);
void xfree(void *ptr);
void *xcalloc(size_t nmemb, size_t size);
void *xrealloc(void *ptr, size_t new_size);
void *xreallocarray(void *ptr, size_t nmemb, size_t size);
int xposix_memalign(void **memptr, size_t alignment, size_t size);
void *xaligned_alloc(size_t alignment, size_t size);

/*
  Number of pointer slots and the length of the checked pattern at
  both ends of an allocation.
*/
#define SLOTS 256
#define EDGE 4096

static void *slots[SLOTS];
static size_t slot_sizes[SLOTS];

/*
  A byte pattern specific to the slot and the offset, so that memory
  reused or overlapped across allocations is detected.
*/
static uint8_t pattern(unsigned int slot, size_t offset) {
	return (uint8_t)(slot * 29 + offset * 253);
}

static void pattern_fill(unsigned int slot, void *ptr, size_t size) {
	uint8_t *p = ptr;
	size_t head = size < EDGE ? size : EDGE;

	for (size_t i = 0; i < head; i++)
		p[i] = pattern(slot, i);
	if (size > EDGE) {
		size_t tail = size - EDGE;

		for (size_t i = tail; i < size; i++)
			p[i] = pattern(slot, i);
	}
}

/*
  Verify the head of an allocation, at most upto bytes, and the tail
  if tail is set. After realloc() only the preserved region can be
  verified, and the old tail is not preserved.
*/
static void pattern_verify(unsigned int slot, void *ptr, size_t size,
			   size_t upto, bool tail) {
	uint8_t *p = ptr;
	size_t head = size < EDGE ? size : EDGE;
	size_t length = head < upto ? head : upto;

	for (size_t i = 0; i < length; i++)
		assert(p[i] == pattern(slot, i));
	if (tail && size > EDGE) {
		size_t start = size - EDGE;

		for (size_t i = start; i < size; i++)
			assert(p[i] == pattern(slot, i));
	}
}

/*
  Verify the pattern and the usable size, then free. Slots must be
  empty when an iteration ends.
*/
static void free_slot(unsigned int slot) {
	void *ptr = slots[slot];

	if (!ptr)
		return;
	assert(xmalloc_usable_size(ptr) == slot_sizes[slot]);
	pattern_verify(slot, ptr, slot_sizes[slot], (size_t)-1, true);
	xfree(ptr);
	slots[slot] = NULL;
	slot_sizes[slot] = 0;
}

/*
  Check that the allocation covers the requested size, record the
  usable size and fill the pattern.
*/
static void slot_store(unsigned int slot, void *ptr, size_t size) {
	size_t usable;

	assert(ptr != NULL);
	usable = xmalloc_usable_size(ptr);
	assert(usable >= size);
	slots[slot] = ptr;
	slot_sizes[slot] = usable;
	pattern_fill(slot, ptr, usable);
}

/*
  Decode the size flavor: plain, around the page and large guard
  thresholds, powers of two and page multiples.
*/
static size_t decode_size(unsigned int flavor, unsigned int s) {
	switch (flavor) {
	case 0:
		return s;
	case 1:
		return 4095 + s % 3;
	case 2:
		return (size_t)1 << (s % 18);
	default:
		return 4096 * (1 + s % 16);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t length) {
	for (size_t off = 0; off + 4 <= length; off += 4) {
		unsigned int op = data[off] & 7;
		unsigned int flavor = (data[off] >> 3) & 3;
		unsigned int flags = data[off] >> 5;
		unsigned int slot = data[off + 1];
		unsigned int s = data[off + 2] | (data[off + 3] << 8);
		size_t size = decode_size(flavor, s);

		switch (op) {
		case 0: {
			void *ptr;

			free_slot(slot);
			ptr = xmalloc(size);
			if (!ptr) {
				// malloc(0) may return NULL
				assert(size == 0);
				break;
			}
			slot_store(slot, ptr, size);
			break;
		}
		case 1: {
			size_t nmemb = s % 64 + 1;
			size_t esize = s % 2048;
			size_t total = nmemb * esize;
			void *ptr;
			uint8_t *p;
			size_t usable;
			size_t zero = total < EDGE ? total : EDGE;

			free_slot(slot);
			ptr = xcalloc(nmemb, esize);
			if (!ptr) {
				// calloc(0) may return NULL
				assert(total == 0);
				break;
			}
			usable = xmalloc_usable_size(ptr);
			assert(usable >= total);
			p = ptr;
			for (size_t i = 0; i < zero; i++)
				assert(p[i] == 0);
			slots[slot] = ptr;
			slot_sizes[slot] = usable;
			pattern_fill(slot, ptr, usable);
			break;
		}
		case 2:
		case 3: {
			size_t new_size = op == 2 ? size :
				(s % 64 + 1) * (s % 2048);
			void *old = slots[slot];
			size_t old_size = slot_sizes[slot];
			void *ptr = op == 2 ? xrealloc(old, new_size) :
				xreallocarray(old, s % 64 + 1, s % 2048);
			size_t usable;
			size_t keep;

			if (!ptr) {
				// realloc(ptr, 0) frees and returns NULL
				assert(new_size == 0);
				slots[slot] = NULL;
				slot_sizes[slot] = 0;
				break;
			}
			usable = xmalloc_usable_size(ptr);
			assert(usable >= new_size);
			if (old) {
				// realloc() preserves this much of the
				// old contents
				keep = old_size < new_size ? old_size :
					new_size;
				keep = keep < EDGE ? keep : EDGE;
				pattern_verify(slot, ptr, usable, keep,
					       false);
			}
			slots[slot] = ptr;
			slot_sizes[slot] = usable;
			pattern_fill(slot, ptr, usable);
			break;
		}
		case 4: {
			size_t alignment = flags & 1 ? 3 :
				(size_t)1 << (3 + s % 10);
			void *ptr;
			int ret;

			free_slot(slot);
			ret = xposix_memalign(&ptr, alignment, size);
			if (ret) {
				// Only the invalid alignment is
				// expected to fail
				assert(alignment == 3);
				assert(ret == EINVAL);
				break;
			}
			if (!ptr) {
				// posix_memalign(_, _, 0) may fail
				assert(size == 0);
				break;
			}
			slot_store(slot, ptr, size);
			break;
		}
		case 5: {
			size_t alignment = (size_t)1 << (3 + s % 10);
			size_t asize = alignment * (1 + s % 33);
			void *ptr;

			free_slot(slot);
			ptr = xaligned_alloc(alignment, asize);
			if (!ptr) {
				// asize is never 0 here
				assert(false);
				break;
			}
			slot_store(slot, ptr, asize);
			break;
		}
		case 6:
			free_slot(slot);
			break;
		default: {
			void *ptr = slots[slot];

			if (!ptr)
				assert(xmalloc_usable_size(NULL) == 0);
			else
				assert(xmalloc_usable_size(ptr) ==
				       slot_sizes[slot]);
			break;
		}
		}
	}

	// Slots must not leak between iterations
	for (unsigned int slot = 0; slot < SLOTS; slot++)
		free_slot(slot);
	return 0;
}

#ifdef STANDALONE
/*
  Deterministic pseudo random test: run a fixed seed splitmix64
  generator and feed the results to LLVMFuzzerTestOneInput(). The
  iteration count can be raised with a command line argument for
  longer exploratory runs.
*/
#define ITERATIONS 512

static uint64_t prng_state = 0x9e3779b97f4a7c15;

static uint64_t prng(void) {
	uint64_t z;

	prng_state += 0x9e3779b97f4a7c15;
	z = prng_state;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
	return z ^ (z >> 31);
}

int main(int argc, char **argv) {
	uint8_t input[256];
	unsigned long iterations = ITERATIONS;

	if (argc > 1)
		iterations = strtoul(argv[1], NULL, 0);

	for (unsigned long i = 0; i < iterations; i++) {
		size_t length = 4 + prng() % (sizeof(input) - 4);

		for (size_t j = 0; j < length; j++)
			input[j] = prng();
		LLVMFuzzerTestOneInput(input, length);
	}
	return 0;
}
#endif // STANDALONE
