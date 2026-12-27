// SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
/*
  libaslrmalloc is a LD_PRELOADed library which replaces malloc() and
  other memory allocation functions from C library. The main design
  goal is not performance or memory consumption but to increase
  address space layout randomization (ASLR), hence the name. This is
  achieved by not trying to keep the pages together, forcing the
  kernel to map pages at random addresses and unmapping old memory
  immediately when possible.

  Compile as a shared library:
    gcc -o libaslrmalloc.so libaslrmalloc.c -fPIC -Wall -g -nostdlib -shared -O
  or as a test program:
    gcc -o test libaslrmalloc.c -Wall -g -DDEBUG=1
  or to verify that libc malloc agrees with the test suite:
    gcc -o test libaslrmalloc.c -Wall -g -DDEBUG=1 -DLIBC

  Usage:
    LD_PRELOAD=/path/to/libaslrmalloc.so program
*/

// Fill character for free()d memory
#define FILL_JUNK 'Z'

#if !LIBC
#if DEBUG
#define malloc xmalloc
#define malloc_usable_size xmalloc_usable_size
#define free xfree
#define calloc xcalloc
#define realloc xrealloc
#define reallocarray xreallocarray
#define posix_memalign xposix_memalign
#define aligned_alloc xaligned_alloc
/* Flawfinder: ignore */
#define memalign xmemalign
#define valloc xvalloc
#define pvalloc xpvalloc
#endif // DEBUG
#endif // !LIBC

// For secure_getenv()
#define _GNU_SOURCE
#include <assert.h>
#if defined(__x86_64__)
#include <cpuid.h>
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#include "config.h"
#if !LIBC
// TODO assumes page size of 4096
#define PAGE_BITS 12
#define PAGE_SIZE (1 << PAGE_BITS)
#define PAGE_MASK (~(PAGE_SIZE - 1))
#define PAGE_ALIGN_UP(size) (((size) + (PAGE_SIZE - 1)) & PAGE_MASK)

// TODO assumes 64 bit longs
#define ULONG_BITS 6
#define ULONG_SIZE (1 << ULONG_BITS)
#define ULONG_MASK (~(ULONG_SIZE - 1))
#define ULONG_ALIGN_UP(size) (((size) + (ULONG_SIZE - 1)) & ULONG_MASK)

#define BITS_PER_BYTE 8

// Avoid addresses within ±32MB of stack
#define STACK_ZONE (32 * 1024 * 1024)
// Avoid addresses in lowest 1MB
#define LOW_ZONE (1 * 1024 * 1024)

#define MIN_ALLOC_BITS 4
#define MIN_ALLOC_SIZE (1 << MIN_ALLOC_BITS)
#define MIN_ALLOC_MASK (~(MIN_ALLOC_SIZE - 1))

#define MAX_SIZE_CLASSES (PAGE_BITS - MIN_ALLOC_BITS)

// Worst case: one bit for each smallest item (MIN_ALLOC_SIZE) per page
#define BITMAP_ULONGS (PAGE_SIZE / MIN_ALLOC_SIZE / ULONG_SIZE)

// TODO use hash tables or modern tree structures to speed up free()
// without weakening ASLR?

/*
  small_pagelist is used for allocating small (16 ... 2048) byte
  slabs and also page tables for internal use. Fields prev,
  hash_next, free_next and free_prev are not used for page
  tables.
*/
struct small_pagelist {
	struct small_pagelist *next, *prev;
	struct small_pagelist *hash_next;
	struct small_pagelist *free_next, *free_prev;
	void *page;
	unsigned long bitmap[BITMAP_ULONGS];
	unsigned long access_randomizer_state;
	// Secret for canaries and junk patterns, never in the page itself
	unsigned long junk_secret;
};

/*
  large_pagelist is used for allocating multiples of page size blocks.
*/
struct large_pagelist {
	struct large_pagelist *next, *prev;
	struct large_pagelist *hash_next;
	void *page;
	size_t size;
};

/*
  Global state for the library.
*/
struct malloc_state {
	// b16, b32, b64, b128, b256, b512, b1024, b2048;
	struct small_pagelist *pagetables;
	struct small_pagelist *small_pages[MAX_SIZE_CLASSES];
	// Pages with at least one free slab, one list per size class
	struct small_pagelist *small_free_pages[MAX_SIZE_CLASSES];
	struct large_pagelist *large_pages;
	struct small_pagelist **small_hash_tables[MAX_SIZE_CLASSES];
	struct large_pagelist **large_hash_table;
	unsigned long small_count[MAX_SIZE_CLASSES];
	unsigned long large_count;
};
static struct malloc_state *state;

// TODO replace global lock with a lock for each list?
static pthread_mutex_t malloc_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long malloc_random_address_mask;
static int malloc_getrandom_bytes;
static int malloc_user_va_space_bits;

// Runtime options
static bool malloc_debug;
static bool malloc_debug_stats;
static char malloc_fill_junk = FILL_JUNK;
static bool malloc_canary = true;
static bool malloc_waf_check = true;
static bool malloc_passthrough;
static bool malloc_strict_malloc0;
static bool malloc_strict_posix_memalign_errno;

static void *(*libc_malloc)(size_t);
static size_t (*libc_malloc_usable_size)(void *);
static void (*libc_free)(void *);
static void *(*libc_calloc)(size_t, size_t);
static void *(*libc_realloc)(void *, size_t);
static void *(*libc_reallocarray)(void *, size_t, size_t);
static int (*libc_posix_memalign)(void **, size_t, size_t);
static void *(*libc_aligned_alloc)(size_t, size_t);
static void *(*libc_memalign)(size_t, size_t);
static void *(*libc_valloc)(size_t);
static void *(*libc_pvalloc)(size_t);

#define DPRINTF(format, ...)                                                 \
	do {                                                                 \
		if (malloc_debug) {                                          \
			/* Flawfinder: ignore */			     \
			char _buf[1024];                                     \
			/* Flawfinder: ignore */			     \
			int _r = snprintf(_buf, sizeof(_buf), "%s: " format, \
					  __FUNCTION__, ##__VA_ARGS__);      \
			if (_r > 0)                                          \
				_r = write(2, _buf, _r);                     \
			(void)_r;                                            \
		}                                                            \
	} while (0)

#define DPRINTF_NOPREFIX(format, ...)                                 \
	do {                                                          \
		if (malloc_debug) {                                   \
			/* Flawfinder: ignore */		      \
			char _buf[1024];                              \
			/* Flawfinder: ignore */		      \
			int _r = snprintf(_buf, sizeof(_buf), format, \
					  ##__VA_ARGS__);             \
			if (_r > 0)                                   \
				_r = write(2, _buf, _r);              \
			(void)_r;                                     \
		}                                                     \
	} while (0)

#if DEBUG_BITMAPS
#define DPRINTF_BM DPRINTF
#else
#define DPRINTF_BM(format, ...) do { } while (0)
#endif

// TODO Maybe the guard pages could be even larger than one page, for
// example fill the entire 2MB page table entry, especially for large
// allocations. If they hold a small number of large items (as opposed
// to large number of small items), a small guard may not be enough.
static unsigned long get_guard_size(size_t size) {
	return PAGE_SIZE;
}

/*
  Get needed random bytes, never giving up.
*/
static void get_random(void *data, size_t bytes) {
	for (;;) {
		ssize_t r = getrandom(data, bytes, GRND_RANDOM);
		if (r == bytes)
			return;
	}
}

/*
  Randomize within [start ... end], inclusive.
*/
static unsigned int randomize_int(unsigned int start, unsigned int end) {
	unsigned int randomizer;
	get_random(&randomizer, sizeof(randomizer));
	return start + randomizer % (end - start + 1);
}

// TODO: possibly use MAP_HUGETLB | MAP_HUGE_2MB in case the alignment
// is already that high
/*
  map pages at a random address, possibly aligned more strictly.
  MAP_FIXED_NOREPLACE is used to avoid already existing mappings. If
  that happens (errno == EEXIST), retry,
*/
static void *mmap_random(size_t size, unsigned long extra_mask) {
	unsigned long stack = (unsigned long)__builtin_frame_address(0);
	unsigned long guard_size = get_guard_size(size);
	for (;;) {
		unsigned long addr;
		get_random(&addr, malloc_getrandom_bytes);

		addr <<= PAGE_BITS;
		addr &= malloc_random_address_mask & extra_mask;

		/*
		  Don't exceed VA space, get too close to the stack
		  or try use too low addresses.
		*/
		if (addr + size + guard_size > (1ULL << malloc_user_va_space_bits) ||
		    (addr + size + guard_size >= stack - STACK_ZONE &&
		     addr - guard_size <= stack + STACK_ZONE) ||
		    addr < LOW_ZONE)
			continue;

		addr -= guard_size;

		void *ret = mmap((void *)addr, size + 2 * guard_size,
				 PROT_READ | PROT_WRITE,
				 MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE,
				 -1, 0);
		if (ret == MAP_FAILED) {
			/*
			  Sadly mmap() can return ENOMEM in case the
			  address supplied exceeds VA space, so this
			  isn't 100% watertight, but we try hard above
			  not to give such addresses to kernel.
			*/
			if (errno == ENOMEM)
				return ret;
			continue;
		}

		unsigned long lower_guard = (unsigned long)ret;
		int r = mprotect((void *)lower_guard, guard_size, PROT_NONE);
		if (r < 0) {
			perror("mprotect lower guard");
			abort();
		}

		unsigned long higher_guard = (unsigned long)ret + guard_size +
			size;
		r = mprotect((void *)higher_guard, guard_size, PROT_NONE);
		if (r < 0) {
			perror("mprotect higher guard");
			abort();
		}

		ret = (void *)((unsigned long)ret + guard_size);
		DPRINTF("returning %p, guard pages at %lx+%lu, %lx+%lu\n", ret,
			lower_guard, guard_size, higher_guard, guard_size);
		return ret;
	}
}

/*
  Find a slab class suitable for the size of the (small) allocation.
*/
static unsigned int get_index(size_t size) {
	for (unsigned int index = MIN_ALLOC_BITS; index < PAGE_BITS; index++)
		if (size <= (1UL << index))
			return index - MIN_ALLOC_BITS;
	return -1;
}

/*
  Index for a slab at the end of page, used for managing the page itself.
*/
static unsigned int last_index(size_t size) {
	for (unsigned int index = MIN_ALLOC_BITS; index < PAGE_BITS; index++)
		if (size <= (1UL << index))
			return (PAGE_SIZE / (1UL << index)) - 1;
	abort();
}

/*
  Get size aligned up to suitable slab size (all powers of 2 from 16 up to
  page size).
*/
static unsigned int align_up_size(size_t size) {
	for (unsigned int index = MIN_ALLOC_BITS; index < PAGE_BITS; index++)
		if (size <= (1UL << index))
			return 1U << index;
	abort();
}

/*
  Get number of bits in a bitmap: number of slabs in one complete page.
*/
static unsigned int bitmap_bits(size_t size) {
	return PAGE_SIZE / align_up_size(size);
}


// Get a bit from bitmap.
static int bitmap_bit(const unsigned long *bitmap, unsigned int bit) {
	return !!(bitmap[bit >> ULONG_BITS] & (1UL << (bit & ~ULONG_MASK)));
}

/*
  Set bit in bitmap: indicates that the slab is in use.
*/
static void bitmap_set(unsigned long *bitmap, unsigned int bit) {
	assert(bitmap_bit(bitmap, bit) == 0);
	bitmap[bit >> ULONG_BITS] |= 1UL << (bit & ~ULONG_MASK);
}

/*
  Clear bit in bitmap: slab is free.
*/
static void bitmap_clear(unsigned long *bitmap, unsigned int bit) {
	assert(bitmap_bit(bitmap, bit) == 1);
	bitmap[bit >> ULONG_BITS] &= ~(1UL << (bit & ~ULONG_MASK));
}

// TODO Use cryptographically secure, but perfect (no collisions) hash
// or randomization function
// https://en.wikipedia.org/wiki/Cryptographically-secure_pseudorandom_number_generator
// https://en.wikipedia.org/wiki/Perfect_hash_function
// https://en.wikipedia.org/wiki/Randomization_function
/*
  Scramble bitmap index. Given an index, maximum index number and
  state, the function computes a pseudorandomized index. The goal is
  that, given an address of an allocated memory block, it's impossible
  to determine addresses of previous or future allocations in the same
  slab page without knowing the secret (which is not in the same
  page). This is also helped by having a separate state for each slab
  page. Of course the number of entries in a page is always very
  small.
*/
static unsigned int scramble_index(unsigned int index, unsigned int max,
				   unsigned long access_randomizer_state) {
	assert(max > 0);
	unsigned int ret = (index + access_randomizer_state) % max;
	DPRINTF_BM("scrambled %u -> %u (max %u state %lx)\n", index, ret, max,
		   access_randomizer_state);
	return ret;
}

/*
  Find a clear (free slab) bit in the bitmap. Not all words in the
  bitmap are used in full.
*/
static int bitmap_find_clear(const unsigned long *bitmap,
			     unsigned int bitmap_bits,
			     unsigned long access_randomizer_state) {
	DPRINTF_BM("bitmap_bits %u (%u words)\n", bitmap_bits,
		   bitmap_bits >> ULONG_BITS);

	for (unsigned int bit = 0; bit < bitmap_bits; bit++) {
		unsigned int scrambled_bit = scramble_index(
			bit, bitmap_bits, access_randomizer_state);

		unsigned int word_index = scrambled_bit >> ULONG_BITS;
		unsigned int bit_index = scrambled_bit & ~ULONG_MASK;
		unsigned long mask = (unsigned long)-1;
		if (bitmap_bits - (scrambled_bit & ULONG_MASK) < ULONG_SIZE)
			mask = (1UL
				<< (bitmap_bits - (scrambled_bit & ULONG_MASK))) -
				1;
		unsigned long word = bitmap[word_index] & mask;

		DPRINTF_BM("checking index %u+%u word %lx mask %lx bit %d "
			   "(original %d) bits left %d\n",
			   word_index, bit_index, word, mask, scrambled_bit, bit,
			   bitmap_bits - scrambled_bit);
		if ((word & (1UL << bit_index)) == 0) {
			DPRINTF_BM("returning %d\n", scrambled_bit);
			return scrambled_bit;
		}
	}
	DPRINTF_BM("returning -1\n");
	return -1;
}

/*
  Check if all bits in the bitmap are clear. Not all words in the
  bitmap are used in full.
*/
static bool bitmap_is_empty(const unsigned long *bitmap,
			    unsigned int bitmap_bits) {
	DPRINTF_BM("bitmap_bits %u (%u words)\n", bitmap_bits,
		bitmap_bits >> ULONG_BITS);

	for (unsigned int b = 0; b < bitmap_bits; b += 1 << ULONG_BITS) {
		unsigned int i = b >> ULONG_BITS;
		unsigned long mask = (unsigned long)-1;

		if (bitmap_bits - b < ULONG_SIZE)
			mask = (1UL << (bitmap_bits - b)) - 1;
		unsigned long word = bitmap[i] & mask;

		DPRINTF_BM("checking index %u word %lx mask %lx bits left %d\n", i,
			word, mask, bitmap_bits - b);
		if (word != 0) {
			DPRINTF_BM("returning false\n");
			return false;
		}
	}
	DPRINTF_BM("returning true\n");
	return true;
}

/*
  Check if all bits in the bitmap are set. Not all words in the
  bitmap are used in full.
*/
static bool bitmap_is_full(const unsigned long *bitmap,
			   unsigned int bitmap_bits) {
	DPRINTF_BM("bitmap_bits %u (%u words)\n", bitmap_bits,
		bitmap_bits >> ULONG_BITS);

	for (unsigned int b = 0; b < bitmap_bits; b += 1 << ULONG_BITS) {
		unsigned int i = b >> ULONG_BITS;
		unsigned long mask = (unsigned long)-1;

		if (bitmap_bits - b < ULONG_SIZE)
			mask = (1UL << (bitmap_bits - b)) - 1;
		unsigned long word = bitmap[i] & mask;

		DPRINTF_BM("checking index %u word %lx mask %lx bits left %d\n", i,
			word, mask, bitmap_bits - b);
		if (word != mask) {
			DPRINTF_BM("returning false\n");
			return false;
		}
	}
	DPRINTF_BM("returning true\n");
	return true;
}

/*
  Given a page, size class index of a slab and the number of the
  position of the slab, return an address in the page.
*/
static void *ptr_to_offset_in_page(void *page, unsigned int size_index, int num) {
	assert(size_index <= MAX_SIZE_CLASSES);
	unsigned long offset = (1UL << (size_index + MIN_ALLOC_BITS)) * (unsigned long)num;
	unsigned long address = ((unsigned long)page) + offset;
	DPRINTF("offsetting page %p size index %u (0x%x) item number "
		"%d -> 0x%lx\n",
		page, size_index, 1 << (size_index + MIN_ALLOC_BITS), num,
		address);
	return (void *)address;
}

/*
  Canary and write-after-free detection.

  Slabs of size classes of CANARY_MIN_SLAB and larger have a canary
  stored at the end of the slab. Freed slabs are filled with a
  per-slot secret pattern (excluding the canary). Both are derived
  with a SplitMix64 mixer from a per-page secret (junk_secret),
  which is stored in the out-of-band page table entry, never in the
  page itself. Thus an attacker who can read or corrupt one slab
  can neither forge other canaries and patterns nor restore a
  pattern to hide writes after free().
*/
#define CANARY_SIZE 8
#define CANARY_MIN_SLAB 64

/*
  Whether slabs of a size class (index) have a canary. Small
  classes don't, because the canary would be a large fraction of
  the slab.
*/
static bool canary_enabled(unsigned int index) {
	return malloc_canary &&
	       (1U << (index + MIN_ALLOC_BITS)) >= CANARY_MIN_SLAB;
}

/*
  Number of canary bytes reserved at the end of a slab.
*/
static unsigned int canary_bytes(unsigned int index) {
	return canary_enabled(index) ? CANARY_SIZE : 0;
}

/*
  Mix a per-page secret with an index using SplitMix64.
*/
static unsigned long mix64(unsigned long secret, unsigned long index) {
	unsigned long z = secret + (index + 1) * 0x9e3779b97f4a7c15UL;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL;
	return z ^ (z >> 31);
}

/*
  Address of a slab in a page.
*/
static void *slot_address(const struct small_pagelist *p,
			  unsigned int index, unsigned int slot) {
	return ptr_to_offset_in_page(p->page, index, (int)slot);
}

/*
  Fill a slab with its per-slot secret pattern, excluding the
  canary region. Used when a page is created and when a slab is
  allocated or freed. Without write-after-free checks the
  configured junk character is used instead.
*/
static void fill_slot_junk(struct small_pagelist *p, unsigned int index,
			   unsigned int slot) {
	if (malloc_fill_junk == '\0')
		return;

	unsigned int slab_size = 1U << (index + MIN_ALLOC_BITS);
	// Don't overwrite the canary
	size_t fill_size = slab_size - canary_bytes(index);
	void *addr = slot_address(p, index, slot);

	if (!malloc_waf_check) {
		memset(addr, malloc_fill_junk, fill_size);
		return;
	}

	unsigned long pattern = mix64(p->junk_secret, slot);
	unsigned long *word = addr;
	for (unsigned int i = 0; i < fill_size / sizeof(*word); i++)
		word[i] = pattern;
}

/*
  Verify that a free slab still contains its secret pattern:
  detect writes after free() when the slab is reused or the page is
  swept.
*/
static void check_slot_junk(const struct small_pagelist *p,
			    unsigned int index, unsigned int slot) {
	if (!malloc_waf_check || malloc_fill_junk == '\0')
		return;

	unsigned int slab_size = 1U << (index + MIN_ALLOC_BITS);
	size_t fill_size = slab_size - canary_bytes(index);
	const unsigned long *word = slot_address(p, index, slot);
	unsigned long pattern = mix64(p->junk_secret, slot);

	for (unsigned int i = 0; i < fill_size / sizeof(*word); i++) {
		if (word[i] != pattern) {
			/*
			  Proven to run by the forked test children, which
			  die with SIGABRT, but gcov can't record a process
			  which dies inside the library.
			*/
			/* LCOV_EXCL_START */
			fprintf(stderr,
				"libaslrmalloc: write after free detected at %p\n",
				&word[i]);
			abort();
			/* LCOV_EXCL_STOP */
		}
	}
}

/*
  Store the canary at the end of a slab.
*/
static void write_slot_canary(struct small_pagelist *p,
			      unsigned int index, unsigned int slot) {
	if (!canary_enabled(index))
		return;

	unsigned int slab_size = 1U << (index + MIN_ALLOC_BITS);
	unsigned long *word = slot_address(p, index, slot);
	word[slab_size / sizeof(*word) - 1] =
		mix64(p->junk_secret ^ 0xD1B54A32D192ED03UL, slot);
}

/*
  Verify the canary at the end of a slab: detect buffer overflows
  past the end of the slab. Any overflow which would reach the next
  slab must pass through the canary.
*/
static void check_slot_canary(const struct small_pagelist *p,
			      unsigned int index, unsigned int slot) {
	if (!canary_enabled(index))
		return;

	unsigned int slab_size = 1U << (index + MIN_ALLOC_BITS);
	const unsigned long *word = slot_address(p, index, slot);

	if (word[slab_size / sizeof(*word) - 1] !=
	    mix64(p->junk_secret ^ 0xD1B54A32D192ED03UL, slot)) {
		/*
		  Proven to run by the forked test children, which
		  die with SIGABRT, but gcov can't record a process
		  which dies inside the library.
		*/
		/* LCOV_EXCL_START */
		fprintf(stderr,
			"libaslrmalloc: canary mismatch, buffer overflow detected at %p\n",
			&word[slab_size / sizeof(*word) - 1]);
		abort();
		/* LCOV_EXCL_STOP */
	}
}

/*
  Sweep the whole slab page on every free() which touches it:
  verify the canaries of all live slabs and the patterns of all
  free slabs. This catches overflows to and writes after free()
  into any slab of the page at the next free(), not only when the
  damaged slab itself is freed or reused. This also verifies the
  whole page right before it is unmapped.
*/
static void sweep_page(struct small_pagelist *p, unsigned int index) {
	bool canary = canary_enabled(index);
	bool waf = malloc_waf_check && malloc_fill_junk != '\0';
	if (!canary && !waf)
		return;

	unsigned int bits = bitmap_bits(1U << (index + MIN_ALLOC_BITS));
	DPRINTF("sweeping page %p class %u (%u slabs)\n", p->page, index,
		bits);
	for (unsigned int slot = 0; slot < bits; slot++) {
		if (bitmap_bit(p->bitmap, slot))
			check_slot_canary(p, index, slot);
		else
			check_slot_junk(p, index, slot);
	}
}

/*
  Dump all pagetables for debugging.
*/
static void pagetables_dump(const char *label) {
	if (!malloc_debug || malloc_passthrough)
		return;

	unsigned int count;
	struct small_pagelist *p;
	for (p = state->pagetables, count = 0; p; p = p->next, count++) {
		DPRINTF("%s: pagetables (%p) [%u] .page=%p rnd=%lx bm=", label,
			p, count, p->page, p->access_randomizer_state);
		for (int i = 0; i < BITMAP_ULONGS; i++)
			DPRINTF_NOPREFIX("%lx ", p->bitmap[i]);
		DPRINTF_NOPREFIX("\n");
	}

	for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++) {
		count = 0;
		for (p = state->small_pages[i]; p; p = p->next, count++) {
			DPRINTF("%s: small_pages[%u] (%p) [%u] .page=%p "
				".rnd=%lx bm=",
				label, i, p, count, p->page,
				p->access_randomizer_state);
			for (unsigned int j = 0; j < BITMAP_ULONGS; j++)
				DPRINTF_NOPREFIX("%lx ", p->bitmap[j]);
			DPRINTF_NOPREFIX("\n");
		}
	}

	count = 0;
	for (struct large_pagelist *p = state->large_pages; p;
	     p = p->next, count++)
		DPRINTF("%s: large_pages (%p) [%u] .page=%p .size=%lx\n", label,
			p, count, p->page, p->size);

	for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++)
		for (unsigned int j = 0; j < PAGE_SIZE / sizeof(void *); j++) {
			if (state->small_hash_tables[i][j]) {
				count = 0;
				for (p = state->small_hash_tables[i][j]; p; p = p->next, count++) {
					DPRINTF("%s: small_hash_tables[%u][%u] (%p) [%u] .page=%p "
						".rnd=%lx bm=",
						label, i, j, p, count, p->page,
						p->access_randomizer_state);
					for (int k = 0; k < BITMAP_ULONGS; k++)
						DPRINTF_NOPREFIX("%lx ", p->bitmap[k]);
					DPRINTF_NOPREFIX("\n");
				}
			}
		}

	for (unsigned int i = 0; i < PAGE_SIZE / sizeof(void *); i++) {
		if (state->large_hash_table[i]) {
			count = 0;
			for (struct large_pagelist *p = state->large_hash_table[i]; p;
			     p = p->hash_next, count++) {
				DPRINTF("%s: large_hash_table[%u] (%p) [%u] .page=%p .size=%lx\n", label,
					i, p, count, p->page, p->size);
			}
		}
	}
}

/*
  Calculate a hash value from address for indexing
  512 (sizeof(void *) / PAGE_SIZE) pointers in a page.
*/
static unsigned int malloc_hash(void *ptr) {
	unsigned int r = 0;
	unsigned long addr = (unsigned long)ptr >> PAGE_BITS;
	// Folding hash of 9 bits
	do {
		r ^= addr & 0x1ff;
		addr >>= 9;
	} while (addr);
	DPRINTF("hash(%p) => %u\n", ptr, r);
	return r;
}
/*
  Allocate a page table entry for internal use from dedicated page
  table slabs.
*/
static struct small_pagelist *pagetable_new(void) {
	struct small_pagelist *ret;

	unsigned int index = get_index(sizeof(*ret));
	for (;;) {
		for (struct small_pagelist *p = state->pagetables; p;
		     p = p->next) {
			int offset = bitmap_find_clear(
				p->bitmap, bitmap_bits(sizeof(*ret)),
				p->access_randomizer_state);

			if (offset >= 0) {
				ret = ptr_to_offset_in_page(p->page, index,
							    offset);
				bitmap_set(p->bitmap, offset);
				goto found;
			}
		}

		// No free entries found, let's allocate a new page.
		void *page = mmap_random(PAGE_SIZE, -1);
		if (page == MAP_FAILED)
			goto oom;

		/*
		  Mark allocation for the page table entry for
		  managing the page itself in the bitmap.
		*/
		// TODO offset could be randomized instead of last index
		int offset = last_index(sizeof(*ret));
		struct small_pagelist *new = ptr_to_offset_in_page(page, index,
								   offset);
		new->page = page;
		bitmap_set(new->bitmap, offset);
		get_random(&new->access_randomizer_state,
			   sizeof(new->access_randomizer_state));
		new->next = state->pagetables;
		DPRINTF("new pagetable %p page %p rnd %lx\n", new, new->page,
			new->access_randomizer_state);
		// New page is inserted at head of list, retry.
		state->pagetables = new;
	}

found:
	DPRINTF("returning %p\n", ret);
	return ret;
oom:
	return NULL;
}

/*
  Free a page table entry.
*/
static void pagetable_free(struct small_pagelist *entry) {
	int size_index = get_index(sizeof(struct small_pagelist));
	for (struct small_pagelist *p = state->pagetables, *prev = p; p;
	     prev = p, p = p->next) {
		DPRINTF(".page=%p bm=%lx\n", p->page, p->bitmap[0]);
		if (((unsigned long)p->page & PAGE_MASK) ==
		    ((unsigned long)entry & PAGE_MASK)) {
			// Calculate the number of the entry for its address
			// using the size class
			unsigned int bit = ((unsigned long)entry & ~PAGE_MASK) >>
				(size_index + MIN_ALLOC_BITS);
			DPRINTF("found match %p == %p, clearing bit %u "
				"(index %d)\n",
				entry, p->page, bit, size_index);
			bitmap_clear(p->bitmap, bit);

			/*
			  Check for emptiness excluding the last bit
			  (entry used for managing the page itself)
			*/
			if (bitmap_is_empty(
				    p->bitmap,
				    last_index(sizeof(struct small_pagelist)))) {
				unsigned long guard_size = get_guard_size(
					PAGE_SIZE);
				DPRINTF("unmap pagetable %p (guards %lu)\n",
					p->page, guard_size);
				/*
				  Because the page contains the entry
				  for managing itself, grab next entry
				  pointer before the page is unmapped.
				*/
				struct small_pagelist *next = p->next;
				int r = munmap((void *)((unsigned long)p->page -
							guard_size),
					       PAGE_SIZE + 2 * guard_size);
				if (r < 0) {
					perror("munmap");
					abort();
				}
				if (prev == p)
					state->pagetables = next;
				else
					prev->next = next;
			}
			return;
		}
	}
	fprintf(stderr, "pagetable_free: %p not found!\n", entry);
	abort();
}

/*
  Add a page to the per size class list of pages with free slabs.
*/
static void small_free_pages_add(unsigned int index,
				 struct small_pagelist *p) {
	p->free_prev = NULL;
	p->free_next = state->small_free_pages[index];
	if (state->small_free_pages[index])
		state->small_free_pages[index]->free_prev = p;
	state->small_free_pages[index] = p;
}

/*
  Remove a page from the per size class list of pages with free
  slabs.
*/
static void small_free_pages_remove(unsigned int index,
				    struct small_pagelist *p) {
	if (p->free_prev)
		p->free_prev->free_next = p->free_next;
	else
		state->small_free_pages[index] = p->free_next;
	if (p->free_next)
		p->free_next->free_prev = p->free_prev;
}

static void is_yes(const char *str, bool *ret) {
	if (strcmp(str, "1") == 0 ||
	    strcmp(str, "y") == 0 ||
	    strcmp(str, "yes") == 0 ||
	    strcmp(str, "true") == 0) {
		*ret = true;
		DPRINTF("checking y/n for '%s' -> true\n", str);
	} else if (strcmp(str, "0") == 0 ||
		   strcmp(str, "n") == 0 ||
		   strcmp(str, "no") == 0 ||
		   strcmp(str, "false") == 0) {
		*ret = false;
		DPRINTF("checking y/n for '%s' -> false\n", str);
	}
}

// Macro because of sizeof(str)
#define CHECK_OPTION(line, str, ptr)					\
	if (strncmp(line, str, sizeof(str) - 1) == 0) 			\
		is_yes(&line[sizeof(str) - 1], ptr)

static void check_env(const char *name, bool *ret) {
	char *value = secure_getenv(name);
	DPRINTF("checking env %s: '%s'\n", name, value);
	if (value)
		is_yes(value, ret);
}

static void init_from_profile(const char *prefix) {
	int r;
	/* Flawfinder: ignore */
	char profile_path[PATH_MAX];
	int profile_file;
	/* Flawfinder: ignore */
	char profile_data[2048];
	r = snprintf(
		profile_path,
		sizeof(profile_path),
		"%s/libaslrmalloc/profiles/%s.profile",
		prefix,
		program_invocation_short_name
	);
	if (r < 0 || r > sizeof(profile_path))
		return;
	/* Flawfinder: ignore */
	profile_file = open(profile_path, O_RDONLY);
	if (profile_file == -1) {
		// Read default profile instead
		r = snprintf(
			     profile_path,
			     sizeof(profile_path),
			     "%s/libaslrmalloc/default.profile",
			     prefix
			     );
		if (r < 0 || r > sizeof(profile_path))
			return;
		/* Flawfinder: ignore */
		profile_file = open(profile_path, O_RDONLY);
		if (profile_file == -1)
			return;
	}

	/* Flawfinder: ignore */
	r = read(profile_file, profile_data, sizeof(profile_data));
	if (r == -1 || r == sizeof(profile_data)) {
		close(profile_file);
		return;
	}
	profile_data[r] = '\0';
	close(profile_file);

	char *saveptr = NULL;
	char *line = strtok_r(profile_data, "\n", &saveptr);
	if (NULL == line)
		return;
	do {
		DPRINTF("checking profile line %s\n", line);
		if (*line == '#')
			continue;
		else CHECK_OPTION(line, "debug=", &malloc_debug);
		else CHECK_OPTION(line, "passthrough=", &malloc_passthrough);
		else CHECK_OPTION(line, "stats=", &malloc_debug_stats);
		else CHECK_OPTION(line, "strict_malloc0=", &malloc_strict_malloc0);
		else CHECK_OPTION(line, "strict_posix_memalign_errno=",
				  &malloc_strict_posix_memalign_errno);
		else CHECK_OPTION(line, "canary=", &malloc_canary);
		else CHECK_OPTION(line, "waf_check=", &malloc_waf_check);
		else if (strncmp(line, "fill_junk=", sizeof("fill_junk=") - 1) == 0)
			malloc_fill_junk = line[sizeof("fill_junk=") - 1];

	} while ((line = strtok_r(NULL, "\n", &saveptr)));
}

/*
  Load a profile named `app.profile` using the name of the
  application. The profiles are loaded from directories
  `/usr/lib/libaslrmalloc/profiles` (distro),
  `/etc/libaslrmalloc/profiles` (local admin), and if the program
  isn't setuid or setgid, $XDG_CONFIG_HOME/libaslrmalloc/profiles (or
  $HOME/.config/libaslrmalloc/profiles).

  If an application specific profile doesn't exist, 'default.profile'
  is loaded instead from the directories, but dropping path component
  'profiles': `/usr/lib/libaslrmalloc/default.profile` and so forth.
*/
static void init_from_profiles(void) {
	init_from_profile(LIBDIR);
	init_from_profile(SYSCONFDIR);
	if (!getauxval(AT_SECURE) &&
	    geteuid() == getuid() && getegid() == getgid()) {
		/* Flawfinder: ignore */
		const char *xdg_config = getenv("XDG_CONFIG_HOME");
		if (xdg_config)
			init_from_profile(xdg_config);
		else {
			/* Flawfinder: ignore */
			const char *home = getenv("HOME");
			if (home) {
				/* Flawfinder: ignore */
				char home_config[PATH_MAX];
				snprintf(home_config, sizeof(home_config),
					 "%s/.config", home);
				init_from_profile(home_config);
			}
		}
	}
#ifdef PROFILE_DIR
	init_from_profile(PROFILE_DIR);
#endif
}

/*
  dlsym() calls calloc(), so let's use a temporary version.
*/
static void *temp_calloc(size_t nmemb, size_t size) {
	/* Flawfinder: ignore */
	static char buf[256];
	static int bufidx;
	void *ret = &buf[bufidx];
	bufidx += size;
	assert(bufidx < sizeof(buf));
	return ret;
}

#if defined(__aarch64__)
/*
  Probe the number of user usable virtual address bits. aarch64
  has no CPUID equivalent instruction available to user space,
  so ask the kernel: try to map the highest pages below each
  power of two, starting from 52 bits (the aarch64 maximum) and
  going downwards. The first accepted address reveals the size of
  the user address space. Unlike on x86_64, all of the bits are
  available to user space.

  Not compiled on x86_64 and thus not covered by the x86_64
  coverage builds.
*/
/* LCOV_EXCL_START */
static int probe_user_va_space_bits(void) {
	for (unsigned int bits = 52; bits >= 33; bits--) {
		// Two pages below the limit: with 52 bit LPA2 the
		// highest page is reserved for the kernel
		void *addr = (void *)((1UL << bits) - 2 * PAGE_SIZE);
		void *ret = mmap(addr, PAGE_SIZE, PROT_NONE,
				 MAP_ANONYMOUS | MAP_PRIVATE |
				 MAP_FIXED_NOREPLACE,
				 -1, 0);
		if (ret == MAP_FAILED)
			continue;

		int r = munmap(ret, PAGE_SIZE);
		if (r < 0) {
			perror("munmap");
			abort();
		}

		return bits;
	}

	// Conservative fallback
	return 35;
}
/* LCOV_EXCL_STOP */
#endif // __aarch64__

/*
  Initialization of the global state.

  We need to allocate at least
  - global state
  - pagelist for the initial page
*/
static __attribute__((constructor)) void init(void) {
	/*
	  Despite using the ELF constructor, the library may be used
	  (perhaps by other libraries' constructors) earlier. Ignore
	  later calls.
	*/
	if (state)
		return;

	int saved_errno = errno;

	init_from_profiles();

	check_env("LIBASLRMALLOC_DEBUG", &malloc_debug);
	check_env("LIBASLRMALLOC_PASSTHROUGH", &malloc_passthrough);
	check_env("LIBASLRMALLOC_STATS", &malloc_debug_stats);
	check_env("LIBASLRMALLOC_STRICT_MALLOC0", &malloc_strict_malloc0);
	check_env("LIBASLRMALLOC_STRICT_POSIX_MEMALIGN_ERRNO",
		  &malloc_strict_posix_memalign_errno);
	check_env("LIBASLRMALLOC_CANARY", &malloc_canary);
	check_env("LIBASLRMALLOC_WAF_CHECK", &malloc_waf_check);

	char *junk = secure_getenv("LIBASLRMALLOC_FILL_JUNK");
	if (junk)
		malloc_fill_junk = *junk;

	/*
	  The internal data structures assume the compile time page
	  size. On a kernel using a different page size (for example
	  aarch64 with 16 KiB or 64 KiB pages), fall back to
	  passthrough mode instead of misbehaving badly.

	  The mismatch can't be triggered in CI: the page size always
	  matches there.
	*/
	long page_size = sysconf(_SC_PAGESIZE);
	if (page_size < 0 || (size_t)page_size != PAGE_SIZE) {
		/* LCOV_EXCL_START */
		fprintf(stderr,
			"libaslrmalloc: unsupported page size %ld, "
			"falling back to libc\n",
			page_size);
		malloc_passthrough = true;
		/* LCOV_EXCL_STOP */
	}

	if (malloc_passthrough) {
		libc_calloc = temp_calloc;
		libc_calloc = dlsym(RTLD_NEXT, "calloc");
		libc_malloc = dlsym(RTLD_NEXT, "malloc");
		libc_malloc_usable_size = dlsym(RTLD_NEXT, "malloc_usable_size");
		libc_free = dlsym(RTLD_NEXT, "free");
		libc_realloc = dlsym(RTLD_NEXT, "realloc");
		libc_reallocarray = dlsym(RTLD_NEXT, "reallocarray");
		libc_posix_memalign = dlsym(RTLD_NEXT, "posix_memalign");
		libc_aligned_alloc = dlsym(RTLD_NEXT, "aligned_alloc");
		libc_memalign = dlsym(RTLD_NEXT, "memalign");
		libc_valloc = dlsym(RTLD_NEXT, "valloc");
		libc_pvalloc = dlsym(RTLD_NEXT, "pvalloc");

		if (
			libc_malloc == NULL
			|| libc_malloc_usable_size == NULL
			|| libc_free == NULL
			|| libc_calloc == NULL
			|| libc_realloc == NULL
			|| libc_reallocarray == NULL
			|| libc_posix_memalign == NULL
			|| libc_aligned_alloc == NULL
			|| libc_memalign == NULL
			|| libc_valloc == NULL
			|| libc_pvalloc == NULL
		)
			abort();

		state = (void *) -1L;
		errno = saved_errno;
		return;
	}

	/*
	  Calculate a mask for requesting random addresses so that the
	  kernel should accept them. This needs the number of user
	  usable virtual address bits, which depends on the
	  architecture:

	  - x86_64: CPUID leaf 0x80000008 reports the number of
	    physical address bits. There are lots of different values
	    from 36 to 57 (https://en.wikipedia.org/wiki/X86). The
	    topmost bit is reserved for kernel space.

	  - aarch64: user space has no CPUID equivalent, so the kernel
	    is probed with mmap(). All of the probed bits are
	    available to user space.

	  - Other 64 bit architectures get a conservative value.
	*/
	malloc_user_va_space_bits = 36;
#if defined(__x86_64__)
	unsigned int eax, unused;
	int r = __get_cpuid(0x80000008, &eax, &unused, &unused, &unused);
	if (r == 1)
		malloc_user_va_space_bits = ((eax >> 8) & 0xff);
	// The topmost bit is reserved for kernel space
	malloc_user_va_space_bits--;
#elif defined(__aarch64__)
	// No decrement: all of the probed bits are available to
	// user space
	malloc_user_va_space_bits = probe_user_va_space_bits();
#else
	// Conservative value for other 64 bit architectures
	malloc_user_va_space_bits--;
#endif
	malloc_random_address_mask = ((1UL << malloc_user_va_space_bits) - 1) &
		PAGE_MASK;

	// Also calculate number of random bytes needed for each address
	malloc_getrandom_bytes = (malloc_user_va_space_bits - PAGE_BITS + 7) / 8;

	/*
	  A temporary bitmap is used to store allocation of the first
	  page for global state and initial internal page tables. This
	  will be moved to the actual internal page table later.
	*/
	unsigned long temp_bitmap = 0;

	/*
	  Allocate a slab page for global state and initial internal
	  pagetables. The global state is an exception for slab use
	  because it occupies multiple slabs. It will never be freed,
	  so this is OK (unless the global state should be freed in
	  the rare case of all allocations get freed).
	*/
	void *pagetables = mmap_random(PAGE_SIZE, -1);
	if (pagetables == MAP_FAILED)
		abort();

	/*
	  Select random slabs for the state. Exclude last index, used
	  below for internal use.
	*/
	int pages_index = get_index(sizeof(struct small_pagelist));
	unsigned int last_offset = last_index(sizeof(struct small_pagelist));
	unsigned int num_slabs = align_up_size(sizeof(*state)) /
		align_up_size(sizeof(struct small_pagelist));
	unsigned int offset = randomize_int(0, last_offset - 1 - num_slabs);
	state = ptr_to_offset_in_page(pagetables, pages_index, offset);

	// Mark slab allocation for global state in the bitmap.
	for (unsigned int i = offset; i < offset + num_slabs; i++)
		bitmap_set(&temp_bitmap, i);

	// Mark allocation for initial internal page tables in the bitmap.
	// TODO offset could be randomized instead of last index
	bitmap_set(&temp_bitmap, last_offset);
	state->pagetables = ptr_to_offset_in_page(pagetables, pages_index,
						  last_offset);
	state->pagetables->page = pagetables;
	get_random(&state->pagetables->access_randomizer_state,
		   sizeof(state->pagetables->access_randomizer_state));
	// Copy temporary bitmap
	state->pagetables->bitmap[0] = temp_bitmap;

	// Allocate hash tables
	for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++) {
		state->small_hash_tables[i] = mmap_random(PAGE_SIZE, -1);
		if (state->small_hash_tables[i] == MAP_FAILED)
			abort();
	}
	state->large_hash_table = mmap_random(PAGE_SIZE, -1);
	if (state->large_hash_table == MAP_FAILED)
		abort();

	DPRINTF("%d VA space bits, mask %16.16lx, getrandom() bytes %d\n",
		malloc_user_va_space_bits, malloc_random_address_mask,
		malloc_getrandom_bytes);
	DPRINTF("main state at %p +%zu\n", state, sizeof(*state));
	pagetables_dump("initial");
	errno = saved_errno;
}

static __attribute__((destructor)) void fini(void) {
	if (!state) {
		DPRINTF("destructor called before constructor\n");
		return;
	}

	if (!malloc_debug || malloc_passthrough)
		return;

	if (malloc_debug_stats) {
		pagetables_dump("final");
		// Output as TSV
		fprintf(stderr, "Size\tCount\n");
		for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++)
			fprintf(stderr, "%d\t%ld\n", 1 << (i + MIN_ALLOC_BITS),
				state->small_count[i]);
		fprintf(stderr, "%d\t%ld\n", PAGE_SIZE, state->large_count);
	}
}

static void *aligned_malloc(size_t size, size_t alignment) {
	int ret_errno = errno;
	void *ret = NULL;

	if (!state)
		init();

	DPRINTF("aligned_malloc(%lu, %lu)\n", size, alignment);

	/*
	  The manual page says that malloc(0) may return NULL but
	  sadly some applications expect it to return accessible
	  memory and Glibc does that.
	*/
	if (size == 0) {
		if (malloc_strict_malloc0)
			goto finish;
		else
			size = 1;
	}

	if (size >= (1UL << malloc_user_va_space_bits) ||
	    alignment >= (1UL << malloc_user_va_space_bits)) {
		ret_errno = ENOMEM;
		goto finish;
	}

	// Get slab size class for the requested size.
	unsigned long extra_mask = ~(alignment - 1);
	unsigned int index = get_index(MAX(size, alignment));
	/*
	  If the canary would not fit at the end of the slab,
	  select the next larger size class. Memory use is
	  secondary to security.
	*/
	if (index != (unsigned int)-1 && canary_enabled(index) &&
	    MAX(size, alignment) + CANARY_SIZE >
		    (1UL << (index + MIN_ALLOC_BITS)))
		index = get_index(MAX(size, alignment) + CANARY_SIZE);
	size_t real_size;
	void *alloc_start;
	struct small_pagelist *fill_page = NULL;
	unsigned int fill_slot = 0;
	if (index == (unsigned int)-1) {
		// New large allocation
		real_size = PAGE_ALIGN_UP(size);

		// TODO separate mutexes for large pages and page table entries?
		pthread_mutex_lock(&malloc_lock);
		struct large_pagelist *new =
			(struct large_pagelist *)pagetable_new();
		if (!new)
			goto oom;
		void *page = mmap_random(real_size, extra_mask);
		if (page == MAP_FAILED)
			goto oom;

		new->page = page;
		new->size = size;

		// Insert in hash table and list
		unsigned int hash = malloc_hash(new->page);
		new->hash_next = state->large_hash_table[hash];
		state->large_hash_table[hash] = new;

		// Insert in doubly linked global list
		if (state->large_pages)
			state->large_pages->prev = new;
		new->next = state->large_pages;
		new->prev = NULL;
		state->large_pages = new;

		DPRINTF("new large page %p .page=%p .size=%lx hash=%u\n", new,
			new->page, new->size, hash);

		state->large_count++;
		/*
		  Randomize start of for example 5000 byte allocation
		  with 256 byte alignment
		*/
		unsigned int align_bits = __builtin_ctzl(extra_mask &
							 MIN_ALLOC_MASK);
		unsigned long page_offset = 0;
		if (align_bits < PAGE_BITS) {
			unsigned long slack = (real_size - size) >> align_bits;
			if (slack) {
				page_offset = randomize_int(0, slack)
					<< align_bits;
				DPRINTF("randomized %p with offset %lu "
					"(%lu positions, %d bits)\n",
					new->page, page_offset, slack,
					align_bits);
			}
		}
		alloc_start = new->page;
		ret = (void *)((unsigned long)new->page + page_offset);
	} else {
		// New small allocation
		real_size = 1 << (index + MIN_ALLOC_BITS);

		// TODO separate mutexes for each slab class and page table
		// entries?
		pthread_mutex_lock(&malloc_lock);

		for (;;) {
			/*
			  Try to find a free entry in the pages with
			  free slabs. All slab pages are page
			  aligned, so they satisfy any alignment of
			  a small slab.
			*/
			for (struct small_pagelist *p =
				     state->small_free_pages[index];
			     p; p = p->free_next) {
				int offset = bitmap_find_clear(
					p->bitmap, bitmap_bits(real_size),
					p->access_randomizer_state);

				if (offset >= 0) {
					DPRINTF("found offset %d ptr %p\n",
						offset, p->page);
					// Detect writes after free()
					check_slot_junk(p, index, offset);
					ret = ptr_to_offset_in_page(
						p->page, index, offset);
					bitmap_set(p->bitmap, offset);
					/*
					  Remove the page from the free
					  slabs list if it became full:
					  allocations no longer need it.
					*/
					if (bitmap_is_full(
						    p->bitmap,
						    bitmap_bits(real_size)))
						small_free_pages_remove(
							index, p);
					/*
					  Randomize start of for example 1600
					  byte allocation with 32 byte alignment
					  in a 2048 byte slab
					*/
					unsigned int align_bits = __builtin_ctzl(
						extra_mask & MIN_ALLOC_MASK);
					unsigned long page_offset = 0;
					if (align_bits <
					    (index + MIN_ALLOC_BITS)) {
						unsigned long slack =
							(real_size -
							 canary_bytes(index) -
							 size) >>
							align_bits;
						if (slack) {
							page_offset =
								randomize_int(0, slack)
								<< align_bits;
							DPRINTF("randomized %p with offset %lu (%lu positions, %d bits)\n",
								ret, page_offset,
								slack,
								align_bits);
						}
					}
					/*
					  Store the canary while still
					  holding the lock so that
					  concurrent frees sweeping this
					  page never see a live slab
					  without a canary. The pattern
					  fill is done later without
					  the lock.
					*/
					write_slot_canary(p, index, offset);
					fill_page = p;
					fill_slot = offset;
					alloc_start = ret;
					ret = (void *)((unsigned long)ret +
						       page_offset);
					goto found;
				}
			}

			// Not found, allocate a new page
			struct small_pagelist *new = pagetable_new();
			if (!new)
				goto oom;

			void *page = mmap_random(PAGE_SIZE, extra_mask);
			if (page == MAP_FAILED)
				goto oom;

			new->page = page;
			/*
			  While the pages returned by mmap() will be
			  zeroed by the kernel, the page table entry
			  received may be an old recycled one, so
			  let's clear the bitmap.
			*/
			memset(new->bitmap, 0, sizeof(new->bitmap));

			// Insert in hash table and list
			unsigned int hash = malloc_hash(new->page);
			new->hash_next = state->small_hash_tables[index][hash];
			state->small_hash_tables[index][hash] = new;

			// Insert in doubly linked global list
			if (state->small_pages[index])
				state->small_pages[index]->prev = new;
			new->next = state->small_pages[index];
			new->prev = NULL;
			state->small_pages[index] = new;

			// All slabs of the new page are free
			small_free_pages_add(index, new);

			get_random(&new->access_randomizer_state,
				   sizeof(new->access_randomizer_state));
			get_random(&new->junk_secret,
				   sizeof(new->junk_secret));

			/*
			  Fill the whole page with the per-slot secret
			  patterns so that unused and freed slabs can
			  be verified.
			*/
			for (unsigned int slot = 0;
			     slot < bitmap_bits(real_size); slot++)
				fill_slot_junk(new, index, slot);

			DPRINTF("new small pagetable at index %u %p .page=%p "
				".rnd=%lx hash=%u\n",
				index, new, new->page,
				new->access_randomizer_state, hash);
			state->small_count[index]++;
			pagetables_dump("post adding new page table");
		}
	}
found:
	// TODO more mutexes
	pthread_mutex_unlock(&malloc_lock);

	if (index == (unsigned int)-1) {
		// Fill new large allocation with the junk character
		if (malloc_fill_junk != '\0') {
			DPRINTF("fill junk %p +%lu\n", alloc_start,
				real_size);
			memset(alloc_start, malloc_fill_junk, real_size);
		}
	} else {
		// Fill the new slab with its secret pattern
		assert(fill_page);
		fill_slot_junk(fill_page, index, fill_slot);
	}
	pagetables_dump("post malloc");
finish:
	DPRINTF("returning %p\n", ret);
	errno = ret_errno;
	return ret;
oom:
	// TODO more mutexes
	pthread_mutex_unlock(&malloc_lock);
	errno = ENOMEM;
	return NULL;
}

/*
  See manual page for malloc().
*/
void *malloc(size_t size) {
	if (malloc_passthrough)
		return libc_malloc(size);

	return aligned_malloc(size, 1);
}

/*
  Glibc extension. See manual page for malloc_usable_size().
*/
size_t malloc_usable_size(void *ptr) {
	if (malloc_passthrough)
		return libc_malloc_usable_size(ptr);

	int saved_errno = errno;
	size_t ret = 0;

	if (!ptr)
		goto finish;

	if (!state)
		init();

	DPRINTF("malloc_usable_size(%p)\n", ptr);
	unsigned long address = (unsigned long)ptr;
	unsigned long page_address = address & PAGE_MASK;
	unsigned int hash = malloc_hash((void *)page_address);

	// Scan the slab pages if the page matches the pointer.
	// TODO separate mutexes for large pages and page table entries?
	pthread_mutex_lock(&malloc_lock);
	for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++) {
		for (struct small_pagelist *p = state->small_hash_tables[i][hash]; p;
		     p = p->hash_next) {
			DPRINTF("pages[%u] .page=%p bm=%lx\n", i, p->page,
				p->bitmap[0]);
			if ((unsigned long)p->page == page_address) {
				// Recover randomization
				unsigned long offset = address &
					((1 << (i + MIN_ALLOC_BITS)) - 1);
				// Reserve the canary
				ret = (1 << (i + MIN_ALLOC_BITS)) - offset -
				      canary_bytes(i);
				goto finish;
			}
		}
	}

	/*
	  Not found in the small slabs, so let's try the large
	  allocations next.
	*/
	DPRINTF("trying large list\n");

	for (struct large_pagelist *p = state->large_hash_table[hash]; p;
	     p = p->hash_next) {
		DPRINTF(".page=%p .size=%lx\n", p->page, p->size);
		if ((unsigned long)p->page == page_address) {
			DPRINTF("found\n");
			// Recover randomization
			unsigned long offset = address & ~PAGE_MASK;
			ret = PAGE_ALIGN_UP(p->size) - offset;
			goto finish;
		}
	}
	// Not found, maybe a bug in the calling program?
	// TODO Optionally just ignore the error?
	fprintf(stderr, "malloc_usable_size: %p not found!\n", ptr);
	abort();
finish:
	// TODO more mutexes
	pthread_mutex_unlock(&malloc_lock);
	DPRINTF("returning %lx\n", ret);
	errno = saved_errno;
	return ret;
}

/*
  See manual page for free(). Glibc manual (3.2.5 Replacing malloc)
  warns that errno shall be preserved.
*/
void free(void *ptr) {
	if (malloc_passthrough)
		return libc_free(ptr);

	int saved_errno = errno;

	if (!ptr)
		goto finish;

	if (!state)
		init();

	DPRINTF("free(%p)\n", ptr);
	unsigned long address = (unsigned long)ptr;
	unsigned long page_address = address & PAGE_MASK;
	unsigned int hash = malloc_hash((void *)page_address);

	// Scan the slab pages if the page matches the pointer.
	// TODO separate mutexes for large pages and page table entries?
	pthread_mutex_lock(&malloc_lock);
	for (unsigned int i = 0; i < MAX_SIZE_CLASSES; i++) {
		for (struct small_pagelist *p = state->small_hash_tables[i][hash],
			     *hash_prev = p; p;
		     hash_prev = p, p = p->hash_next) {
			DPRINTF("checking index %u hash %u list %p page %p\n",
				i, hash, p, p->page);
			if ((unsigned long)p->page == page_address) {
				unsigned int bits = bitmap_bits(
					1 << (i + MIN_ALLOC_BITS));
				unsigned int slot = (address & ~PAGE_MASK) >>
					(i + MIN_ALLOC_BITS);
				bool was_full = bitmap_is_full(p->bitmap, bits);

				// Check the canary of this slab
				check_slot_canary(p, i, slot);

				bitmap_clear(p->bitmap, slot);

				// Refill the freed slab with its pattern
				fill_slot_junk(p, i, slot);

				/*
				  Sweep the whole page: verify the
				  canaries of all live slabs and the
				  patterns of all free slabs.
				*/
				sweep_page(p, i);

				if (bitmap_is_empty(p->bitmap, bits)) {
					unsigned long guard_size =
						get_guard_size(PAGE_SIZE);
					// Immediately unmap pages
					DPRINTF("unmap small %p (guards %lu)\n",
						p->page, guard_size);
					int r = munmap(
						(void *)((unsigned long)p->page -
							 guard_size),
						PAGE_SIZE + 2 * guard_size);
					if (r < 0) {
						perror("munmap");
						abort();
					}

					// Update hash table and list
					if (hash_prev == p)
						state->small_hash_tables[i][hash] = p->hash_next;
					else
						hash_prev->hash_next = p->hash_next;

					// Update doubly linked global list
					if (p->prev == NULL)
						state->small_pages[i] = p->next;
					else
						p->prev->next = p->next;
					if (p->next)
						p->next->prev = p->prev;

					// Update the free slabs list
					small_free_pages_remove(i, p);

					pagetable_free(p);
				} else if (was_full) {
					/*
					  The page was full before this
					  free(): add it to the free
					  slabs list.
					*/
					small_free_pages_add(i, p);
				}
				goto found;
			}
		}
	}

	/*
	  Not found in the small slabs, so let's try the large
	  allocations next.
	*/
	DPRINTF("trying large list\n");

	for (struct large_pagelist *p = state->large_hash_table[hash],
		     *hash_prev = p; p;
	     hash_prev = p, p = p->hash_next) {
		DPRINTF(".page=%p .size=%lx\n", p->page, p->size);
		if ((unsigned long)p->page == page_address) {
			// Immediately unmap all freed memory
			unsigned long guard_size = get_guard_size(p->size);
			DPRINTF("unmap large %p +%lu + guard %lu\n", p->page,
				p->size, guard_size);
			int r = munmap(
				(void *)((unsigned long)p->page - guard_size),
				p->size + 2 * guard_size);
			if (r < 0) {
				perror("munmap");
				abort();
			}

			// Update hash table and list
			if (hash_prev == p)
				state->large_hash_table[hash] = p->hash_next;
			else
				hash_prev->hash_next = p->hash_next;

			// Update doubly linked global list
			if (p->prev == NULL)
				state->large_pages = p->next;
			else
				p->prev->next = p->next;
			if (p->next)
				p->next->prev = p->prev;

			pagetable_free((struct small_pagelist *)p);
			goto found;
		}
	}
	// Not found, maybe a bug in the calling program?
	// TODO Optionally just ignore the error?
	fprintf(stderr, "free: %p not found!\n", ptr);
	abort();
found:
	// TODO more mutexes
	pthread_mutex_unlock(&malloc_lock);
	pagetables_dump("post free");
finish:
	errno = saved_errno;
}

/*
  See manual page for calloc(). Locking is handled by malloc().
*/
void *calloc(size_t nmemb, size_t size) {
	if (malloc_passthrough)
		return libc_calloc(nmemb, size);

	int saved_errno = errno;

	/*
	  Handle overflow in the multiplication by using 128 bit
	  arithmetic.
	*/
	__uint128_t new_size = (__uint128_t)nmemb * (__uint128_t)size;
	if (new_size > (__uint128_t)(1ULL << malloc_user_va_space_bits)) {
		errno = ENOMEM;
		return NULL;
	}
	void *ptr = malloc((size_t)new_size);
	if (ptr) {
		memset(ptr, 0, (size_t)new_size);
		errno = saved_errno;
	}
	return ptr;
}

/*
  See manual page for calloc(). Locking is handled by
  malloc_usable_size(), malloc() and free().
*/
void *realloc(void *ptr, size_t new_size) {
	if (malloc_passthrough)
		return libc_realloc(ptr, new_size);

	int saved_errno = errno;

	if (!ptr)
		return malloc(new_size);
	if (new_size == 0) {
		free(ptr);
		errno = saved_errno;
		return NULL;
	}
	size_t old_size = malloc_usable_size(ptr);
	DPRINTF("realloc(%p, %lu) old_size %lu\n", ptr, new_size, old_size);
	// TODO introduce an internal version of malloc() which does
	// not touch memory. All of it will be copied or filled with
	// junk.
	void *ret = malloc(new_size);
	if (!ret) {
		errno = ENOMEM;
		return NULL;
	}
	/* Flawfinder: ignore */
	memcpy(ret, ptr, MIN(old_size, new_size));

	if (new_size > old_size && malloc_fill_junk != '\0') {
		// Fill new part of memory with junk
		/* Flawfinder: ignore */
		DPRINTF("fill junk %p +%lu\n", &((char *)ret)[old_size],
			new_size - old_size);
		/* Flawfinder: ignore */
		memset(&((char *)ret)[old_size], malloc_fill_junk,
		       new_size - old_size);
	}
	free(ptr);
	DPRINTF("returning %p\n", ret);
	errno = saved_errno;
	return ret;
}

/*
  Glibc extension. See manual page for reallocarray(). Locking is
  handled by realloc().
*/
void *reallocarray(void *ptr, size_t nmemb, size_t size) {
	if (malloc_passthrough)
		return libc_reallocarray(ptr, nmemb, size);

	__uint128_t new_size = (__uint128_t)nmemb * (__uint128_t)size;
	if (new_size > (__uint128_t)(1ULL << malloc_user_va_space_bits)) {
		errno = ENOMEM;
		return NULL;
	}
	return realloc(ptr, (size_t)new_size);
}

/*
  See manual page for posix_memalign(). Locking is
  handled by aligned_malloc().
*/
int posix_memalign(void **memptr, size_t alignment, size_t size) {
	if (malloc_passthrough)
		return libc_posix_memalign(memptr, alignment, size);

	int saved_errno = errno;

	DPRINTF("posix_memalign(%p, %lx, %lx)\n", memptr, alignment, size);
	if ((alignment & (sizeof(void *) - 1)) != 0 || !powerof2(alignment)) {
		DPRINTF("returning EINVAL\n");
		return EINVAL;
	}

	void *ptr = aligned_malloc(size, alignment);
	if (ptr) {
		*memptr = ptr;
		DPRINTF("returning %p\n", ptr);
		errno = saved_errno;
		return 0;
	} else {
		int ret = errno;
		DPRINTF("returning error: %m\n");
		// Glibc does not save errno
		if (malloc_strict_posix_memalign_errno)
			errno = saved_errno;
		return ret;
	}
}

/*
  Glibc extension. See manual page for aligned_alloc(). Locking is
  handled by posix_memalign().
*/
void *aligned_alloc(size_t alignment, size_t size) {
	if (malloc_passthrough)
		return libc_aligned_alloc(alignment, size);

	DPRINTF("aligned_alloc(%lx, %lx)\n", alignment, size);
	void *ret = NULL;
	int r = posix_memalign(&ret, alignment, size);
	if (r != 0)
		errno = r;
	return ret;
}

/*
  Obsolete. See manual page for memalign(). Locking is
  handled by aligned_alloc().
*/
/* Flawfinder: ignore */
void *memalign(size_t alignment, size_t size) {
	if (malloc_passthrough)
		return libc_memalign(alignment, size);

	return aligned_alloc(alignment, size);
}

/*
  Obsolete. See manual page for valloc(). Locking is
  handled by aligned_alloc().
*/
void *valloc(size_t size) {
	if (malloc_passthrough)
		return libc_valloc(size);

	return aligned_alloc(PAGE_SIZE, size);
}

/*
  Obsolete. See manual page for pvalloc(). Locking is
  handled by aligned_alloc().
*/
void *pvalloc(size_t size) {
	if (malloc_passthrough)
		return libc_pvalloc(size);

	return aligned_alloc(PAGE_SIZE, size);
}

#endif // !LIBC

#if DEBUG
#ifndef ROUNDS1
// Warning: will allocate 2^ROUNDS1 of memory
#define ROUNDS1 10
#endif // ROUNDS1
#ifndef ROUNDS2
#define ROUNDS2 16
#endif // ROUNDS2
#ifndef ROUNDS3
#define ROUNDS3 129
#endif // ROUNDS3

static void check_align(void *ptr, size_t align) {
	assert(((unsigned long)ptr & (align - 1)) == 0);
}

#if !LIBC
/*
  Override abort() in tests to restore the default SIGABRT
  disposition so the parent still observes the signal. The forked
  children call __gcov_dump() themselves before entering the
  library: dumping here would be too late, as the gcov runtime
  allocates with malloc(), which would deadlock on the malloc lock
  already held by free() inside the library.
*/
#if defined(__GCOV__) || defined(ASLRMALLOC_GCOV)
extern void __gcov_dump(void);
#endif
void abort(void) {
	// Only runs in processes dying without exit handlers, after
	// their final gcov dump: unrecordable
	/* LCOV_EXCL_START */
	signal(SIGABRT, SIG_DFL);
	raise(SIGABRT);
	_exit(SIGABRT);
	/* LCOV_EXCL_STOP */
}
#endif // !LIBC

int main(void) {
	for (int i = 0; i < ROUNDS1; i++) {
		void *ptrv[ROUNDS2];
		for (int j = 0; j < ROUNDS2; j++) {
			ptrv[j] = malloc(1UL << i);
			assert(ptrv[j]);
			check_align(ptrv[j], sizeof(void *));
			// Test that all memory is writable
			memset(ptrv[j], 0, 1UL << i);
			// Check that all pointers are unique
			for (int k = 0; k < j; k++)
				assert(ptrv[j] != ptrv[k]);
		}
#if DEBUG_2
		for (int j = 0; j < ROUNDS2; j++) {
			ptrv[j] = realloc(ptrv[j], (1UL << i) + 4096);
			// Test that all memory is writable
			assert(ptrv[j]);
			check_align(ptrv[j], sizeof(void *));
			memset(ptrv[j], 0, (1UL << i) + 4096);
			ptrv[j] = realloc(ptrv[j], (1UL << i));
			// Test that all memory is writable
			assert(ptrv[j]);
			check_align(ptrv[j], sizeof(void *));
			memset(ptrv[j], 0, 1UL << i);
			// Check that all pointers are unique
			for (int k = 0; k < j; k++)
				assert(ptrv[j] != ptrv[k]);
		}
#endif // DEBUG_2
		for (int j = 0; j < ROUNDS2; j++)
			free(ptrv[j]);
	}

	/*
	  Test a large enough number of largest of small allocations
	  (2048) to check that new pages can be allocated (and freed
	  later) for internal page table entries.
	*/
	void *ptrv[ROUNDS3];
	for (int j = 0; j < ROUNDS3; j++) {
		ptrv[j] = malloc(2048);
		assert(ptrv[j]);
		check_align(ptrv[j], sizeof(void *));
		// Test that memory is writable
		memset(ptrv[j], 0, 2048);
		// Check that all pointers are unique
		for (int k = 0; k < j; k++)
			assert(ptrv[j] != ptrv[k]);
	}
	for (int j = 0; j < ROUNDS3; j++)
		free(ptrv[j]);

	// Test that errno is saved throughout the several next tests.
	errno = EBADF;

	// free(NULL) is OK
	free(NULL);

	/*
	  The manual page says that malloc(0) may return NULL but
	  sadly some applications expect it to return accessible
	  memory and Glibc does that.
	*/
	void *ptr = malloc(0);
	free(ptr);

	ptr = malloc(1);
	assert(ptr);
	check_align(ptr, sizeof(void *));
	size_t usable_size = malloc_usable_size(ptr);
	assert(usable_size >= 1);
	/*
	  Can't test all usable size because of buffer overflow
	  detectors but we can test the initial size.
	*/
	memset(ptr, 0, 1);
	ptr = realloc(ptr, 0); // Equal to free()
	assert(ptr == NULL);
	free(ptr);

	/*
	  The manual page says that calloc(0) may return NULL but
	  sadly some applications expect it to return accessible
	  memory and Glibc does that.
	*/
	ptr = calloc(0, 0);
	free(ptr);

	ptr = calloc(4096, 1);
	assert(ptr);
	check_align(ptr, sizeof(void *));
	// Test that all memory is writable
	memset(ptr, 0, 4096);
	void *ptr2 = calloc(4096, 4);
	assert(ptr2);
	check_align(ptr2, sizeof(void *));
	// Test that all memory is writable
	memset(ptr2, 0, 4096 * 4);
	free(ptr);
	free(ptr2);

	/*
	  Test that errno was saved throughout the several previous
	  tests.
	*/
	assert(errno == EBADF);

	ptr = malloc(1);
	check_align(ptr, sizeof(void *));
	ptr = reallocarray(ptr, 2048, 1);
	check_align(ptr, sizeof(void *));
	free(ptr);

	// malloc_usable_size(NULL) should return 0
	usable_size = malloc_usable_size(NULL);
	assert(usable_size == 0);

	errno = EBADF;
	ptr = (void *)(unsigned long)1234;
	// Error expected: bad alignment
	int r = posix_memalign(&ptr, 3, 1);
	// Neither errno nor the pointer should be touched
	assert(errno == EBADF && r == EINVAL &&
	       ptr == (void *)(unsigned long)1234);

	errno = EBADF;
	// Error expected: bad alignment
	r = posix_memalign(&ptr, 48, 1);
	// Neither errno nor the pointer should be touched
	assert(errno == EBADF && r == EINVAL &&
	       ptr == (void *)(unsigned long)1234);

	errno = EBADF;
	r = posix_memalign(&ptr, 8192, 1);
	assert(errno == EBADF && r == 0);
	check_align(ptr, 8192);
	free(ptr);

	errno = EBADF;
	r = posix_memalign(&ptr, 256, 5000);
	assert(errno == EBADF && r == 0);
	check_align(ptr, 256);
	free(ptr);

	errno = EBADF;
	r = posix_memalign(&ptr, 32, 1600);
	assert(errno == EBADF && r == 0);
	check_align(ptr, 32);
	free(ptr);

	ptr = aligned_alloc(8192, 1);
	check_align(ptr, 8192);
	free(ptr);

	ptr = aligned_alloc(2048, 256);
	check_align(ptr, 2048);
	free(ptr);

	/* Flawfinder: ignore */
	ptr = memalign(8192, 1);
	check_align(ptr, 8192);
	free(ptr);

	size_t page_size = sysconf(_SC_PAGE_SIZE);
	ptr = valloc(1);
	check_align(ptr, page_size);
	free(ptr);

	ptr = pvalloc(1);
	check_align(ptr, page_size);
	free(ptr);

	errno = EBADF;
	// Test OOM
	ptr = malloc((size_t)1024 * 1024 * 1024 * 1024 * 1024);
	assert(errno == ENOMEM);

	errno = EBADF;
	// Test OOM
	ptr = realloc(NULL, (size_t)1024 * 1024 * 1024 * 1024 * 1024);
	assert(errno == ENOMEM);

	errno = EBADF;
	ptr = malloc(1);
	// Test OOM
	ptr2 = realloc(ptr, (size_t)1024 * 1024 * 1024 * 1024 * 1024);
	assert(errno == ENOMEM && ptr2 == NULL);

	errno = EBADF;
	ptr = malloc(1);
	// Test multiplication overflow
	ptr2 = reallocarray(ptr, INT_MAX, INT_MAX);
	assert(errno == ENOMEM && ptr2 == NULL);

	errno = EBADF;
	// Test multiplication overflow
	ptr = calloc(INT_MAX, INT_MAX);
	assert(errno == ENOMEM);

	ptr = (void *)(unsigned long)1234;
	// Test OOM
	r = posix_memalign(&ptr, 8192, (size_t)1024 * 1024 * 1024 * 1024 * 1024);
	/*
	  The manual page claims that errno would not be set, but
	  actually Glibc does that.
	*/
	assert(r == ENOMEM && ptr == (void *)(unsigned long)1234);

	errno = EBADF;
	// Test OOM
	ptr = aligned_alloc(8192, (size_t)1024 * 1024 * 1024 * 1024 * 1024);
	assert(errno == ENOMEM);

	errno = EBADF;
	/*
	  Test too large alignment. On 5 level paging systems (57
	  virtual address bits) also a 1 TB alignment is available, so
	  accept either ENOMEM or a correctly aligned pointer.
	*/
	ptr = aligned_alloc((size_t)1024 * 1024 * 1024 * 1024 * 1024, 8192);
	if (ptr) {
		check_align(ptr, (size_t)1024 * 1024 * 1024 * 1024 * 1024);
		free(ptr);
	} else {
		assert(errno == ENOMEM);
	}

#if !LIBC
	/*
	  Canary and write-after-free detection tests. These use a size
	  class (512) which has a canary. The tests are skipped if the
	  features are disabled with profile or environment options.
	*/
	if (!malloc_passthrough) {
		if (malloc_canary) {
			// malloc_usable_size() must leave room for the
			// canary
			ptr = malloc(300);
			assert(ptr);
			usable_size = malloc_usable_size(ptr);
			assert(usable_size >= 300 &&
			       usable_size <= 512 - CANARY_SIZE);
			// Legal use of the whole usable size must not
			// abort
			memset(ptr, 0xA5, usable_size);
			free(ptr);

			// A request which leaves no room for the canary is
			// bumped to the next size class: the usable size
			// can't be from the 512 class, whose maximum is
			// 512 - CANARY_SIZE
			ptr = malloc(512 - CANARY_SIZE + 1);
			assert(ptr);
			usable_size = malloc_usable_size(ptr);
			assert(usable_size >= 512 - CANARY_SIZE + 1);
			memset(ptr, 0xA5, usable_size);
			free(ptr);

			// Buffer overflow must abort
			pid_t pid = fork();
			assert(pid >= 0);
			if (pid == 0) {
				ptr = malloc(300);
				assert(ptr);
				memset(ptr, 0xA5,
				       malloc_usable_size(ptr) + CANARY_SIZE);
				/*
				  Record the child's counters before free()
				  aborts inside the library. Neither GCC nor
				  Clang defines __GCOV__, so Meson defines
				  ASLRMALLOC_GCOV for coverage builds.
				*/
#if defined(__GCOV__) || defined(ASLRMALLOC_GCOV)
				__gcov_dump();
#endif
				// Aborts inside the library, unrecordable
				free(ptr); // LCOV_EXCL_LINE
				_exit(0);
			}
			int status;
			assert(wait(&status) == pid);
			assert(WIFSIGNALED(status) &&
			       WTERMSIG(status) == SIGABRT);
		}

		if (malloc_waf_check && malloc_fill_junk != '\0') {
			// Write after free() must abort when detected on
			// slab reuse
			pid_t pid = fork();
			assert(pid >= 0);
			if (pid == 0) {
				ptr = malloc(300);
				ptr2 = malloc(300);
				assert(ptr && ptr2);
				free(ptr);
				// Write after free()
				memset(ptr, 0x41, 16);
				/*
				  Record the child's counters before free()
				  triggers the detection. Neither GCC nor
				  Clang defines __GCOV__, so Meson defines
				  ASLRMALLOC_GCOV for coverage builds.
				*/
#if defined(__GCOV__) || defined(ASLRMALLOC_GCOV)
				__gcov_dump();
#endif
				// Aborts inside the library, unrecordable
				free(ptr2); // LCOV_EXCL_LINE
				_exit(0);
			}
			int status;
			assert(wait(&status) == pid);
			assert(WIFSIGNALED(status) &&
			       WTERMSIG(status) == SIGABRT);
		}
	}
#ifdef PROFILE_DIR
#if EXPECT_PROFILE_CHANGE
	assert(malloc_debug == true);
	assert(malloc_fill_junk == 'X');
	assert(malloc_strict_malloc0 == true);
	assert(malloc_strict_posix_memalign_errno == true);
	assert(malloc_debug_stats == true);
#else // EXPECT_PROFILE_CHANGE
	assert(malloc_debug == false);
	assert(malloc_fill_junk == FILL_JUNK);
	assert(malloc_strict_malloc0 == false);
	assert(malloc_strict_posix_memalign_errno == false);
	assert(malloc_debug_stats == false);
#endif // EXPECT_PROFILE_CHANGE

#if EXPECT_PASSTHROUGH
	assert(malloc_passthrough == true);
#endif // EXPECT_PASSTHROUGH
#endif // PROFILE_DIR
#endif // !LIBC

	return 0;
}
#endif // DEBUG
