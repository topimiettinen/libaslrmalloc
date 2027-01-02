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
// Bits of a CPU page table directory entry with 4 KiB pages: 2 MiB
#define PMD_BITS 21
#define PMD_SIZE (1 << PMD_BITS)
#define PMD_MASK (~(PMD_SIZE - 1))
#define HUGE_2MB_SIZE (2UL * 1024 * 1024)
#define HUGE_1GB_SIZE (1024UL * 1024 * 1024)

#ifndef MAP_HUGE_SHIFT
#define MAP_HUGE_SHIFT 26
#endif
#ifndef MAP_HUGE_2MB
#define MAP_HUGE_2MB (21UL << MAP_HUGE_SHIFT)
#endif
#ifndef MAP_HUGE_1GB
#define MAP_HUGE_1GB (30UL << MAP_HUGE_SHIFT)
#endif

// TODO assumes 64 bit longs
#define ULONG_BITS 6
#define ULONG_SIZE (1 << ULONG_BITS)
#define ULONG_MASK (~(ULONG_SIZE - 1))
#define ULONG_ALIGN_UP(size) (((size) + (ULONG_SIZE - 1)) & ULONG_MASK)

#define BITS_PER_BYTE 8

// Avoid addresses within ±32MB of stack
#define STACK_ZONE (32 * 1024 * 1024)
// AddressSanitizer detection: GCC defines __SANITIZE_ADDRESS__,
// Clang __has_feature(address_sanitizer). The __has_feature()
// check must be nested inside defined(__has_feature): older GCC
// (before 14) doesn't support __has_feature and fails with
// "missing binary operator" even when the defined() guard on the
// same line is false.
#if defined(__SANITIZE_ADDRESS__)
#define ADDRESS_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ADDRESS_SANITIZER 1
#else
#define ADDRESS_SANITIZER 0
#endif
#else
#define ADDRESS_SANITIZER 0
#endif
/*
  Avoid addresses in lowest 1MB. When compiled with
  AddressSanitizer, avoid also the rest of the low memory range
  and the shadow gap in the middle of the user address space,
  whose shadow is unmapped by design, since instrumented
  accesses to mappings there would crash: keep the mappings in
  the high memory range the shadow covers, with a 2 GiB margin
  below its start.

  On x86_64, the shadow covers only the 48 bit address space
  layout: the high memory range starts at a fixed address and
  the bit count is capped in init().

  On aarch64, the shadow offset is 0x1000000000 and the shadow
  scales with the address space size: the high memory range
  starts at 1/8 of the user address space plus the shadow
  offset, calculated from the probed bit count at runtime, and
  the bit count needs no capping.
*/
#if ADDRESS_SANITIZER && defined(__x86_64__)
#define LOW_ZONE 0x1000ffff8000UL
#define MAX_USER_VA_BITS 47
#elif ADDRESS_SANITIZER && defined(__aarch64__)
#define ASAN_SHADOW_OFFSET 0x1000000000UL
#define LOW_ZONE ((1UL << (malloc_user_va_space_bits - 3)) + \
		  ASAN_SHADOW_OFFSET + 0x80000000UL)
#else
#define LOW_ZONE (1 * 1024 * 1024)
#endif

#define MIN_ALLOC_BITS 4
#define MIN_ALLOC_SIZE (1 << MIN_ALLOC_BITS)
#define MIN_ALLOC_MASK (~(MIN_ALLOC_SIZE - 1))

#define MAX_SIZE_CLASSES (PAGE_BITS - MIN_ALLOC_BITS)

// Worst case: one bit for each smallest item (MIN_ALLOC_SIZE) per page
#define BITMAP_ULONGS (PAGE_SIZE / MIN_ALLOC_SIZE / ULONG_SIZE)

/*
  small_pagelist is used for allocating small (16 ... 2048) byte
  slabs and also page tables for internal use. Fields prev,
  free_next and free_prev are not used for page tables. Index is
  the size class of the slabs of the page, or of the page table
  entries of an internal page table slab page.
*/
struct small_pagelist {
	struct small_pagelist *next, *prev;
	struct small_pagelist *free_next, *free_prev;
	void *page;
	unsigned int index;
	unsigned long bitmap[BITMAP_ULONGS];
	unsigned long access_randomizer_state;
	// Secret for canaries and junk patterns, never in the page itself
	unsigned long junk_secret;
};

/*
  large_pagelist is used for allocating multiples of page size blocks.
*/
struct large_pagelist {
	void *page;
	size_t size;
	size_t hugepage_size;
};

/*
  The live pages are indexed with multi level page tables, path
  compressed radix trees similar to CPU page tables. Each slot
  holds a pointer to a small or large page table entry or to a
  middle page table, with the type identified by the lowest bits
  of the pointer. A middle table is expanded only when two pages
  collide in the same slot, and a middle table with only one
  entry left is replaced by the entry, so leaf entries can be at
  any level and the number of middle tables stays small. The
  tables are protected by the malloc lock.

  The entries are at least 16 byte aligned, which leaves the
  lowest 2 bits free for the type tag.
*/
#define MIDDLE_PAGE_BITS 6
#define MIDDLE_PAGE_SIZE (1UL << MIDDLE_PAGE_BITS)
#define MIDDLE_PAGE_TYPE_MASK ~3UL
#define MIDDLE_PAGE_TYPE_MIDDLE 0
#define MIDDLE_PAGE_TYPE_SMALL 1
#define MIDDLE_PAGE_TYPE_LARGE 2

struct middle_page_table {
	void *table[MIDDLE_PAGE_SIZE];
};

/*
  Global state for the library.
*/
struct malloc_state {
	// b16, b32, b64, b128, b256, b512, b1024, b2048;
	struct small_pagelist *pagetables;
	// Page table entries of the middle tables
	struct small_pagelist *middle_pagetables;
	// Pages of the internal pools with free page table slots
	struct small_pagelist *pagetable_free_pages;
	struct small_pagelist *middle_pagetable_free_pages;
	// All live pages, indexed by page address
	void *all_pages;
	struct small_pagelist *small_pages[MAX_SIZE_CLASSES];
	// Pages with at least one free slab, one list per size class
	struct small_pagelist *small_free_pages[MAX_SIZE_CLASSES];
	unsigned long small_count[MAX_SIZE_CLASSES];
	unsigned long large_count;
};
static struct malloc_state *state;
static pthread_once_t state_init_once = PTHREAD_ONCE_INIT;

// TODO replace global lock with a lock for each list?
static pthread_mutex_t malloc_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long malloc_random_address_mask;
static int malloc_getrandom_bytes;
static int malloc_user_va_space_bits;

enum hugepage_mode {
	HUGEPAGES_OFF,
	HUGEPAGES_THP,
	HUGEPAGES_2MB,
	HUGEPAGES_1GB
};

// Runtime options
static bool malloc_debug;
static bool malloc_debug_stats;
static char malloc_fill_junk = FILL_JUNK;
static bool malloc_canary = true;
static bool malloc_waf_check = true;
static bool malloc_passthrough;
static bool malloc_strict_malloc0;
static bool malloc_strict_posix_memalign_errno;
static enum hugepage_mode malloc_hugepages;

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

/*
  Guards prevent other mappings from getting too near an allocation.
  Page sized mappings (slab and internal pool pages) get one page of
  guards on each side. Larger mappings (large allocations) also fill
  the rest of the adjacent 2 MiB CPU page table entries and one whole
  entry on each side: other mappings are kept at least 2 MiB away
  from a large allocation, and the guards need only a few page table
  entries. The guards are a pure function of the mapping address and
  size, so that free() can recompute them.
*/
static void get_guard_sizes(unsigned long addr, size_t size,
			    unsigned long *lower_guard,
			    unsigned long *upper_guard) {
	if (size > PAGE_SIZE) {
		unsigned long end_offset = (addr + size) & ~PMD_MASK;

		*lower_guard = PMD_SIZE + (addr & ~PMD_MASK);
		*upper_guard = PMD_SIZE +
			((PMD_SIZE - end_offset) & ~PMD_MASK);
	} else {
		*lower_guard = PAGE_SIZE;
		*upper_guard = PAGE_SIZE;
	}
}

/*
  Get needed random bytes, never giving up.
*/
static void get_random(void *data, size_t bytes) {
	for (;;) {
		ssize_t r = getrandom(data, bytes, GRND_RANDOM);
		if (r == (ssize_t)bytes)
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

static size_t get_hugepage_size(enum hugepage_mode mode, size_t size) {
	size_t page_size;

	switch (mode) {
	case HUGEPAGES_THP:
	case HUGEPAGES_2MB:
		page_size = HUGE_2MB_SIZE;
		break;
	case HUGEPAGES_1GB:
		page_size = HUGE_1GB_SIZE;
		break;
	default:
		return 0;
	}
	if (size == 0 || size % page_size != 0)
		return 0;
	return page_size;
}

/*
  map pages at a random address, possibly aligned more strictly.
  MAP_FIXED_NOREPLACE is used to avoid already existing mappings. If
  that happens (errno == EEXIST), retry,
*/
static void *mmap_random(size_t size, unsigned long extra_mask,
			 size_t hugepage_size, bool use_thp,
			 size_t *actual_hugepage_size) {
	unsigned long stack = (unsigned long)__builtin_frame_address(0);
	if (actual_hugepage_size)
		*actual_hugepage_size = 0;
	for (;;) {
		unsigned long addr;
		get_random(&addr, malloc_getrandom_bytes);

		addr <<= PAGE_BITS;
		unsigned long address_mask = malloc_random_address_mask & extra_mask;
		if (hugepage_size)
			address_mask &= ~(hugepage_size - 1);
		addr &= address_mask;

		unsigned long lower_guard, upper_guard;
		get_guard_sizes(addr, size, &lower_guard, &upper_guard);

		/*
		  Don't exceed VA space, get too close to the stack
		  or try use too low addresses.
		*/
		if (addr + size + upper_guard >
		    (1ULL << malloc_user_va_space_bits) ||
		    (addr + size + upper_guard >= stack - STACK_ZONE &&
		     addr - lower_guard <= stack + STACK_ZONE) ||
		    addr - lower_guard < LOW_ZONE)
			continue;

		int flags = MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_PRIVATE;
		if (hugepage_size && !use_thp) {
			int huge_flags = hugepage_size == HUGE_1GB_SIZE ?
				MAP_HUGE_1GB : MAP_HUGE_2MB;
			void *data = mmap((void *)addr, size,
					  PROT_READ | PROT_WRITE,
					  flags | MAP_HUGETLB | huge_flags, -1, 0);
			if (data == MAP_FAILED) {
				hugepage_size = 0;
				continue;
			}

			void *lower = mmap((void *)(addr - lower_guard), lower_guard,
					   PROT_NONE, flags, -1, 0);
			if (lower == MAP_FAILED) {
				/* LCOV_EXCL_START */
				if (munmap(data, size) < 0) {
					perror("munmap hugepage data");
					abort();
				}
				/* LCOV_EXCL_STOP */
				hugepage_size = 0;
				continue;
			}

			void *upper = mmap((void *)(addr + size), upper_guard,
					   PROT_NONE, flags, -1, 0);
			if (upper == MAP_FAILED) {
				/* LCOV_EXCL_START */
				if (munmap(lower, lower_guard) < 0) {
					perror("munmap lower guard");
					abort();
				}
				/* LCOV_EXCL_STOP */
				/* LCOV_EXCL_START */
				if (munmap(data, size) < 0) {
					perror("munmap hugepage data");
					abort();
				}
				/* LCOV_EXCL_STOP */
				hugepage_size = 0;
				continue;
			}

			if (actual_hugepage_size)
				*actual_hugepage_size = hugepage_size;
			DPRINTF("returning %p, guards at %lx+%lu, %lx+%lu\n", data,
				addr - lower_guard, lower_guard, addr + size,
				upper_guard);
			return data;
		}

		void *ret = mmap((void *)(addr - lower_guard),
				 size + lower_guard + upper_guard,
				 PROT_READ | PROT_WRITE, flags, -1, 0);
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

		unsigned long lower_guard_addr = (unsigned long)ret;
		int r = mprotect((void *)lower_guard_addr, lower_guard,
				 PROT_NONE);
		if (r < 0) {
			perror("mprotect lower guard");
			abort();
		}

		unsigned long higher_guard_addr = (unsigned long)ret +
			lower_guard + size;
		r = mprotect((void *)higher_guard_addr, upper_guard,
			     PROT_NONE);
		if (r < 0) {
			perror("mprotect higher guard");
			abort();
		}

		ret = (void *)((unsigned long)ret + lower_guard);
#ifdef MADV_HUGEPAGE
		if (hugepage_size && use_thp && madvise(ret, size, MADV_HUGEPAGE) < 0)
			DPRINTF("madvise: %m");
#endif
		DPRINTF("returning %p, guards at %lx+%lu, %lx+%lu\n", ret,
			lower_guard_addr, lower_guard, higher_guard_addr,
			upper_guard);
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

/*
  Scramble bitmap index. Given an index, maximum index number and
  state, the function computes a pseudorandomized index. The goal is
  that, given an address of an allocated memory block, it's impossible
  to determine addresses of previous or future allocations in the same
  slab page without knowing the secret (which is not in the same
  page). This is also helped by having a separate state for each slab
  page. Of course the number of entries in a page is always very
  small.

  The scramble is a keyed permutation of the index range: a four
  round Feistel network over the smallest power of two domain which
  holds all indexes, with the round keys precomputed by
  scramble_init() from the secret. The network alternates between
  unequal halves, so domains with an odd number of bits need no
  padding. Unlike the previously used additive scramble, the
  permutation can't be solved from a few observed index pairs.
*/
struct scramble_state {
	unsigned long access_randomizer_state;
	unsigned int max;
	unsigned int lbits;
	unsigned int rbits;
	unsigned int rmask;
	unsigned long keys[8];
};

/*
  Precompute the round keys of the Feistel network and the constants
  of the index range, so that scramble_index() can be called
  repeatedly for the same range without repeating this work.
*/
static void scramble_init(struct scramble_state *scramble,
			  unsigned int max,
			  unsigned long access_randomizer_state) {
	assert(max > 0);

	scramble->access_randomizer_state = access_randomizer_state;
	scramble->max = max;

	// Number of bits in the smallest power of two domain which
	// holds all indexes
	unsigned int bits = 2;
	while ((1u << bits) < max)
		bits++;
	scramble->lbits = bits / 2;
	scramble->rbits = bits - bits / 2;
	scramble->rmask = (1u << scramble->rbits) - 1;

	unsigned long key = access_randomizer_state;
	for (unsigned int i = 0; i < 8; i++) {
		key = key * 0x9E3779B97F4A7C15UL + 0xBF58476D1CE4E5B9UL;
		scramble->keys[i] = key;
	}
}

static unsigned int scramble_index(unsigned int index,
				   const struct scramble_state *scramble) {
	assert(index < scramble->max);

	unsigned int lbits = scramble->lbits;
	unsigned int rbits = scramble->rbits;
	unsigned int rmask = scramble->rmask;
	unsigned int ret;

	do {
		unsigned int left = index >> rbits;
		unsigned int right = index & rmask;

		for (unsigned int round = 0; round < 4; round++) {
			// Inlined round function: keyed mixing
			// of the other half; the top bits are used
			unsigned long key = scramble->keys[2 * round];
			unsigned int f =
				right + (unsigned int)(key >> 32);

			f ^= f >> 15;
			f *= 0x2C1B3C6FU;
			f ^= f >> 13;
			left ^= f >> (32 - lbits);

			key = scramble->keys[2 * round + 1];
			f = left + (unsigned int)(key >> 32);
			f ^= f >> 15;
			f *= 0x2C1B3C6FU;
			f ^= f >> 13;
			right ^= f >> (32 - rbits);
		}
		ret = (left << rbits) | right;

		DPRINTF_BM("scrambled %u -> %u (max %u state %lx)\n", index,
			   ret, scramble->max,
			   scramble->access_randomizer_state);

		// Cycle walking: retry indexes out of range
		index = ret;
	} while (ret >= scramble->max);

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

	struct scramble_state scramble;

	scramble_init(&scramble, bitmap_bits, access_randomizer_state);

	for (unsigned int bit = 0; bit < bitmap_bits; bit++) {
		unsigned int scrambled_bit = scramble_index(bit, &scramble);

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
static void *ptr_to_offset_in_page(void *page, unsigned int size_index,
				    int num) {
	assert(size_index <= MAX_SIZE_CLASSES);
	unsigned long offset = (1UL << (size_index + MIN_ALLOC_BITS)) *
			       (unsigned long)num;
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
  Dump one multi level page table entry.
*/
static void middle_table_dump(void *midptr, const char *label,
			      int search_bits, unsigned long addr) {
	if (!midptr)
		return;

	assert(search_bits >= MIN_ALLOC_BITS);

	switch ((unsigned long)midptr & ~MIDDLE_PAGE_TYPE_MASK) {
	case MIDDLE_PAGE_TYPE_MIDDLE: {
		const struct middle_page_table *mid =
			(const void *)((unsigned long)midptr &
				      MIDDLE_PAGE_TYPE_MASK);
		unsigned int count = 0;

		for (unsigned int i = 0; i < MIDDLE_PAGE_SIZE; i++)
			if (mid->table[i]) {
				count++;
				unsigned long lower_addr =
					addr | (unsigned long)i <<
					(search_bits - MIDDLE_PAGE_BITS);
				DPRINTF("%s: middle page %p [%u] (0x%lx): %p\n",
					label, &mid->table[i], i, lower_addr,
					mid->table[i]);
				middle_table_dump(mid->table[i], label,
						  search_bits -
						  MIDDLE_PAGE_BITS,
						  lower_addr);
			}
		assert(count != 0);
		break;
	}
	case MIDDLE_PAGE_TYPE_SMALL: {
		const struct small_pagelist *p =
			(const void *)((unsigned long)midptr &
				      MIDDLE_PAGE_TYPE_MASK);

		DPRINTF("%s: small page (%p) .page=%p .index=%u .rnd=%lx bm=",
			label, p, p->page, p->index,
			p->access_randomizer_state);
		for (unsigned int i = 0; i < BITMAP_ULONGS; i++)
			DPRINTF_NOPREFIX("%lx ", p->bitmap[i]);
		DPRINTF_NOPREFIX("\n");
		break;
	}
	case MIDDLE_PAGE_TYPE_LARGE: {
		const struct large_pagelist *p =
			(const void *)((unsigned long)midptr &
				      MIDDLE_PAGE_TYPE_MASK);

		DPRINTF("%s: large page (%p) .page=%p .size=%lx\n",
			label, p, p->page, p->size);
		break;
	}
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

	for (p = state->middle_pagetables, count = 0; p;
	     p = p->next, count++) {
		DPRINTF("%s: middle_pagetables (%p) [%u] .page=%p rnd=%lx bm=",
			label, p, count, p->page,
			p->access_randomizer_state);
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

	DPRINTF("%s: all_pages\n", label);
	middle_table_dump(state->all_pages, label,
			  malloc_user_va_space_bits, 0);
}
/*
  The list of pages with free slots of a page table slab pool.
*/
static struct small_pagelist **pool_free_pages(
	struct small_pagelist **pagetable) {
	if (pagetable == &state->pagetables)
		return &state->pagetable_free_pages;
	return &state->middle_pagetable_free_pages;
}

/*
  Add a page of a page table slab pool to the list of pages with
  free slots.
*/
static void pool_free_pages_add(struct small_pagelist **pagetable,
				struct small_pagelist *p) {
	struct small_pagelist **free_pages = pool_free_pages(pagetable);

	p->free_prev = NULL;
	p->free_next = *free_pages;
	if (*free_pages)
		(*free_pages)->free_prev = p;
	*free_pages = p;
}

/*
  Remove a page of a page table slab pool from the list of pages
  with free slots.
*/
static void pool_free_pages_remove(struct small_pagelist **pagetable,
				   struct small_pagelist *p) {
	struct small_pagelist **free_pages = pool_free_pages(pagetable);

	if (p->free_prev)
		p->free_prev->free_next = p->free_next;
	else
		*free_pages = p->free_next;
	if (p->free_next)
		p->free_next->free_prev = p->free_prev;
}

/*
  Allocate a page table entry for internal use from dedicated page
  table slab pools, with slots of the given size. The pages of the
  first pool are managed by an entry stored in the page itself,
  the pages of the other pool (the middle tables) by an entry from
  the first pool.
*/
static struct small_pagelist *pagetable_new(struct small_pagelist **pagetable,
					    size_t size) {
	struct small_pagelist *ret;

	unsigned int index = get_index(size);
	for (;;) {
		/*
		  Find a free slot from the pages with free slots:
		  every page in the list has at least one, so full
		  pages are not scanned.
		*/
		for (struct small_pagelist *p = *pool_free_pages(pagetable);
		     p; p = p->free_next) {
			int offset = bitmap_find_clear(
				p->bitmap, bitmap_bits(size),
				p->access_randomizer_state);

			if (offset >= 0) {
				ret = ptr_to_offset_in_page(p->page, index,
							    offset);
				bitmap_set(p->bitmap, offset);
				/*
				  Remove the page from the list if it
				  became full: allocations no longer
				  need it.
				*/
				if (bitmap_is_full(p->bitmap,
						   bitmap_bits(size)))
					pool_free_pages_remove(pagetable,
							       p);
				goto found;
			}
		}

		// No free entries found, let's allocate a new page.
		void *page = mmap_random(PAGE_SIZE, -1, 0, false, NULL);
		if (page == MAP_FAILED)
			goto oom;

		/*
		  Mark allocation for the page table entry for
		  managing the page itself in the bitmap. The last
		  index is deliberate: pagetable_free() finds the
		  entry which manages a page in its last slot,
		  without scanning the page.
		*/
		unsigned int offset = last_index(size);
		struct small_pagelist *new;

		if (pagetable == &state->pagetables) {
			new = ptr_to_offset_in_page(page, index, offset);
			bitmap_set(new->bitmap, offset);
		} else {
			new = pagetable_new(&state->pagetables,
					    sizeof(struct small_pagelist));
			if (!new) {
				munmap(page, PAGE_SIZE);
				goto oom;
			}
			// The entry may be a recycled one
			memset(new->bitmap, 0, sizeof(new->bitmap));
		}
		new->page = page;
		new->index = index;
		get_random(&new->access_randomizer_state,
			   sizeof(new->access_randomizer_state));
		new->next = *pagetable;
		new->prev = NULL;
		if (new->next)
			new->next->prev = new;
		DPRINTF("new pagetable %p page %p rnd %lx\n", new, new->page,
			new->access_randomizer_state);
		// New page is inserted at head of list, retry.
		*pagetable = new;

		// The new page has free slots
		pool_free_pages_add(pagetable, new);
	}

found:
	DPRINTF("returning %p\n", ret);
	return ret;
oom:
	return NULL;
}

/*
  Free a page table entry from its pool.
*/
static void pagetable_free(struct small_pagelist **pagetable,
			   struct small_pagelist *entry) {
	struct small_pagelist *p, *prev;

	if (pagetable == &state->pagetables) {
		/*
		  The pages of the first pool are managed by the
		  entry in their last slot, so the managing entry
		  can be found in constant time from the address of
		  the freed entry, without scanning the pool pages.
		*/
		p = ptr_to_offset_in_page(
			(void *)((unsigned long)entry & PAGE_MASK),
			get_index(sizeof(struct small_pagelist)),
			last_index(sizeof(struct small_pagelist)));
		prev = p->prev;
	} else {
		/*
		  The pages of the other pool are managed by entries
		  from the first pool, which must be searched, but
		  there are only a few of them.
		*/
		for (p = *pagetable, prev = NULL; p;
		     prev = p, p = p->next) {
			DPRINTF(".page=%p bm=%lx\n", p->page, p->bitmap[0]);
			if (((unsigned long)p->page & PAGE_MASK) ==
			    ((unsigned long)entry & PAGE_MASK))
				break;
		}

		if (!p) {
			fprintf(stderr, "pagetable_free: %p not found!\n",
				entry);
			abort();
		}
	}

	// Calculate the number of the entry for its address
	// using the size class
	unsigned int bit = ((unsigned long)entry & ~PAGE_MASK) >>
			(p->index + MIN_ALLOC_BITS);
	DPRINTF("found match %p == %p, clearing bit %u (index %d)\n",
		entry, p->page, bit, p->index);
	/*
	  A full page is not in the list of pages with free slots:
	  the freed slot adds it back, unless the page becomes empty
	  and is unmapped.
	*/
	bool was_full = bitmap_is_full(
		p->bitmap, bitmap_bits(1 << (p->index + MIN_ALLOC_BITS)));
	bitmap_clear(p->bitmap, bit);

	/*
	  Check for emptiness. For the first pool, exclude the
	  last bit, which is used for managing the page itself;
	  the entries of other pools are managed elsewhere.
	*/
	size_t check_entries;
	if (pagetable == &state->pagetables)
		check_entries = last_index(sizeof(struct small_pagelist));
	else
		check_entries = bitmap_bits(1 << (p->index + MIN_ALLOC_BITS));

	if (bitmap_is_empty(p->bitmap, check_entries)) {
		unsigned long lower_guard, upper_guard;
		get_guard_sizes((unsigned long)p->page, PAGE_SIZE,
				&lower_guard, &upper_guard);
		DPRINTF("unmap pagetable %p (guards %lu+%lu)\n", p->page,
			lower_guard, upper_guard);
		/*
		  Because the page may contain the entry for
		  managing itself, grab next entry pointer before
		  the page is unmapped.
		*/
		struct small_pagelist *next = p->next;

		// Remove from the list of pages with free slots
		pool_free_pages_remove(pagetable, p);
		int r = munmap((void *)((unsigned long)p->page -
					lower_guard),
			       PAGE_SIZE + lower_guard + upper_guard);
		if (r < 0) {
			perror("munmap");
			abort();
		}
		if (prev)
			prev->next = next;
		else
			*pagetable = next;
		if (next)
			next->prev = prev;
		/*
		  The managing entries of other pools come
		  from the first pool.
		*/
		if (pagetable != &state->pagetables)
			pagetable_free(&state->pagetables, p);
	} else if (was_full) {
		/*
		  The page was full before this free(): add it to the
		  list of pages with free slots.
		*/
		pool_free_pages_add(pagetable, p);
	}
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

/*
  Insert a page table entry into a multi level page table, keyed
  by the page address.
*/
static void middle_table_insert(void **midptr, void *entry, void *page,
				int search_bits, int type) {
	assert(midptr);
	assert(search_bits >= MIDDLE_PAGE_BITS);

	if (!*midptr) {
		*midptr = (void *)((unsigned long)entry | type);
		DPRINTF("inserted entry %p type %d at %p\n", entry, type,
			midptr);
		return;
	}

	int old_type = (unsigned long)*midptr & ~MIDDLE_PAGE_TYPE_MASK;
	if (old_type == MIDDLE_PAGE_TYPE_MIDDLE) {
		struct middle_page_table *mid =
			(void *)((unsigned long)*midptr &
				 MIDDLE_PAGE_TYPE_MASK);
		unsigned int i = ((unsigned long)page >>
				  (search_bits - MIDDLE_PAGE_BITS)) &
				 (MIDDLE_PAGE_SIZE - 1);

		middle_table_insert(&mid->table[i], entry, page,
				    search_bits - MIDDLE_PAGE_BITS, type);
		return;
	}

	/*
	  Two pages collide in this slot: expand the leaf into a new
	  middle page table and insert both entries again.
	*/
	void *old = (void *)((unsigned long)*midptr & MIDDLE_PAGE_TYPE_MASK);
	void *old_page = old_type == MIDDLE_PAGE_TYPE_SMALL
		? ((struct small_pagelist *)old)->page
		: ((struct large_pagelist *)old)->page;
	struct middle_page_table *new =
		(struct middle_page_table *)pagetable_new(
			&state->middle_pagetables,
			sizeof(struct middle_page_table));

	if (!new) {
		fprintf(stderr, "libaslrmalloc: cannot allocate a middle "
			"page table\n");
		abort();
	}
	memset(new, 0, sizeof(*new));
	*midptr = (void *)((unsigned long)new | MIDDLE_PAGE_TYPE_MIDDLE);
	DPRINTF("expanded slot %p to middle page table %p\n", midptr, new);
	middle_table_insert(midptr, old, old_page, search_bits, old_type);
	middle_table_insert(midptr, entry, page, search_bits, type);
}

/*
  Delete the page table entry of a page from a multi level page
  table, keyed by the page address. Must only be called after
  the entry has been found with middle_table_find().
*/
static void middle_table_delete(void **midptr, unsigned long page_address,
				int search_bits) {
	assert(midptr);
	assert(search_bits >= MIDDLE_PAGE_BITS);

	if (!*midptr)
		return;

	int type = (unsigned long)*midptr & ~MIDDLE_PAGE_TYPE_MASK;
	if (type != MIDDLE_PAGE_TYPE_MIDDLE) {
		*midptr = NULL;
		return;
	}

	struct middle_page_table *mid =
		(void *)((unsigned long)*midptr & MIDDLE_PAGE_TYPE_MASK);
	unsigned int i = (page_address >> (search_bits - MIDDLE_PAGE_BITS)) &
			 (MIDDLE_PAGE_SIZE - 1);

	middle_table_delete(&mid->table[i], page_address,
			    search_bits - MIDDLE_PAGE_BITS);

	/*
	  A middle page table with only one leaf entry left is
	  replaced by the entry, and an empty middle page table is
	  freed and the slot cleared.
	*/
	unsigned int count = 0;
	void *found = NULL;

	for (i = 0; i < MIDDLE_PAGE_SIZE; i++)
		if (mid->table[i]) {
			count++;
			found = mid->table[i];
		}

	if (count > 1)
		return;

	/*
	  A middle page table with only one leaf entry left is
	  replaced by the entry, and an empty middle page table is
	  freed and the slot cleared. A remaining middle page table
	  must be kept: its slots are indexed with the shift of
	  this level, but the parent slot would be traversed with
	  the shift of the parent level.
	*/
	if (count == 1 &&
	    ((unsigned long)found & ~MIDDLE_PAGE_TYPE_MASK) ==
		    MIDDLE_PAGE_TYPE_MIDDLE)
		return;

	DPRINTF("replacing middle page table %p with %p\n", mid, found);
	pagetable_free(&state->middle_pagetables,
		       (struct small_pagelist *)mid);
	*midptr = found;
}

/*
  Find the page table entry of a page in a multi level page
  table, keyed by the page address. Returns the slot holding the
  tagged entry, or NULL if the page is not in the table.
*/
static void **middle_table_find(void **midptr, unsigned long page_address,
				int search_bits) {
	assert(midptr);
	assert(search_bits >= MIDDLE_PAGE_BITS);

	if (!*midptr)
		return NULL;

	int type = (unsigned long)*midptr & ~MIDDLE_PAGE_TYPE_MASK;
	if (type != MIDDLE_PAGE_TYPE_MIDDLE) {
		void *entry = (void *)((unsigned long)*midptr &
				       MIDDLE_PAGE_TYPE_MASK);
		void *entry_page = type == MIDDLE_PAGE_TYPE_SMALL
			? ((struct small_pagelist *)entry)->page
			: ((struct large_pagelist *)entry)->page;

		/*
		  A compressed leaf can be reached also with the
		  address of another page which shares the high bits:
		  verify the page.
		*/
		if ((unsigned long)entry_page != page_address)
			return NULL;
		return midptr;
	}

	struct middle_page_table *mid =
		(void *)((unsigned long)*midptr & MIDDLE_PAGE_TYPE_MASK);
	unsigned int i = (page_address >> (search_bits - MIDDLE_PAGE_BITS)) &
			 (MIDDLE_PAGE_SIZE - 1);

	return middle_table_find(&mid->table[i], page_address,
				 search_bits - MIDDLE_PAGE_BITS);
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

static bool parse_hugepages(const char *str, enum hugepage_mode *mode) {
	if (strcmp(str, "off") == 0 || strcmp(str, "0") == 0)
		*mode = HUGEPAGES_OFF;
	else if (strcmp(str, "thp") == 0 || strcmp(str, "1") == 0)
		*mode = HUGEPAGES_THP;
	else if (strcmp(str, "2m") == 0 || strcmp(str, "2M") == 0 ||
		 strcmp(str, "2") == 0 || strcmp(str, "2097152") == 0)
		*mode = HUGEPAGES_2MB;
	else if (strcmp(str, "1g") == 0 || strcmp(str, "1G") == 0 ||
		 strcmp(str, "1073741824") == 0)
		*mode = HUGEPAGES_1GB;
	else
		return false;
	return true;
}

static void check_hugepages(const char *value) {
	enum hugepage_mode mode;
	if (parse_hugepages(value, &mode))
		malloc_hugepages = mode;
	else
		DPRINTF("ignoring invalid hugepages value\n");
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
	if (r < 0 || r >= (int)sizeof(profile_path))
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
		if (r < 0 || r >= (int)sizeof(profile_path))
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
		else if (strncmp(line, "hugepages=", sizeof("hugepages=") - 1) == 0)
			check_hugepages(line + sizeof("hugepages=") - 1);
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
		if (xdg_config) {
			init_from_profile(xdg_config);
		} else {
			/* Flawfinder: ignore */
			const char *home = getenv("HOME");
			if (home) {
				/* Flawfinder: ignore */
				char home_config[PATH_MAX];
				int r = snprintf(
					home_config, sizeof(home_config),
					"%s/.config", home);
				if (r < 0 || r >= (int)sizeof(home_config))
					return;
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
	(void)nmemb;
	bufidx += size;
	assert(bufidx < (int)sizeof(buf));
	return ret;
}

#if defined(__x86_64__) || defined(__aarch64__)
/*
  Probe the number of user usable virtual address bits, which
  is a property of the kernel paging mode, not of the CPU: try
  to map the highest pages below each power of two, starting
  from the architecture maximum and going downwards. The first
  accepted address reveals the size of the user address space.
*/
static int probe_user_va_space_bits(unsigned int max_bits) {
	for (unsigned int bits = max_bits; bits >= 33; bits--) {
		// Two pages below the limit: with 52 bit LPA2 and 56
		// bit 5 level paging the highest page is reserved
		// for the kernel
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
#endif // __x86_64__ || __aarch64__

/*
  Initialization of the global state.

  We need to allocate at least
  - global state
  - pagelist for the initial page
*/
static void init_internal(void) {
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

	char *hugepages = secure_getenv("LIBASLRMALLOC_HUGEPAGES");
	if (hugepages)
		check_hugepages(hugepages);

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
	  usable virtual address bits, which is a property of the
	  kernel paging mode: 47 bits with 4 level paging and 56 bits
	  with 5 level paging on x86_64, and up to 52 bits with LPA2
	  on aarch64. The kernel is probed with mmap() on both.

	  Other 64 bit architectures get a conservative value.
	*/
	malloc_user_va_space_bits = 36;
#if defined(__x86_64__)
	malloc_user_va_space_bits = probe_user_va_space_bits(56);
#if ADDRESS_SANITIZER
	/*
	  The AddressSanitizer shadow covers only the 48 bit
	  address space layout: cap to the 4 level paging limit,
	  also on 5 level paging kernels.
	*/
	if (malloc_user_va_space_bits > MAX_USER_VA_BITS)
		malloc_user_va_space_bits = MAX_USER_VA_BITS;
#endif
#elif defined(__aarch64__)
	malloc_user_va_space_bits = probe_user_va_space_bits(52);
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
	void *pagetables = mmap_random(PAGE_SIZE, -1, 0, false, NULL);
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
	// The last index is deliberate: pagetable_free() finds the entry
	// which manages a page in its last slot, without scanning the page.
	bitmap_set(&temp_bitmap, last_offset);
	state->pagetables = ptr_to_offset_in_page(pagetables, pages_index,
						  last_offset);
	state->pagetables->page = pagetables;
	get_random(&state->pagetables->access_randomizer_state,
		   sizeof(state->pagetables->access_randomizer_state));
	// Copy temporary bitmap
	state->pagetables->bitmap[0] = temp_bitmap;
	state->pagetables->index = pages_index;
	// The state page has free page table slots
	pool_free_pages_add(&state->pagetables, state->pagetables);

	DPRINTF("%d VA space bits, mask %16.16lx, getrandom() bytes %d\n",
		malloc_user_va_space_bits, malloc_random_address_mask,
		malloc_getrandom_bytes);
	DPRINTF("main state at %p +%zu\n", state, sizeof(*state));
	pagetables_dump("initial");
	errno = saved_errno;
}

/*
  Thread-safe one-time initialization wrapper. pthread_once()
  guarantees init_internal() runs exactly once even when multiple
  threads call malloc() concurrently before the ELF constructor.
*/
static void init_once(void) {
	pthread_once(&state_init_once, init_internal);
}

static __attribute__((constructor)) void init(void) {
	init_once();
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

	init_once();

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
			(struct large_pagelist *)pagetable_new(
				&state->pagetables,
				sizeof(struct small_pagelist));
		if (!new)
			goto oom;
		size_t hugepage_size = get_hugepage_size(malloc_hugepages, size);
		bool use_thp = hugepage_size && malloc_hugepages == HUGEPAGES_THP;
		void *page = mmap_random(real_size, extra_mask, hugepage_size, use_thp,
					 &hugepage_size);
		if (page == MAP_FAILED)
			goto oom;

		new->page = page;
		new->size = size;
		new->hugepage_size = hugepage_size;

		// Insert in the multi level page table
		middle_table_insert(&state->all_pages, new, page,
				    malloc_user_va_space_bits,
				    MIDDLE_PAGE_TYPE_LARGE);

		DPRINTF("new large page %p .page=%p .size=%lx\n", new,
			new->page, new->size);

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
			struct small_pagelist *new =
				pagetable_new(&state->pagetables,
					      sizeof(struct small_pagelist));
			if (!new)
				goto oom;

			void *page = mmap_random(PAGE_SIZE, extra_mask, 0, false, NULL);
			if (page == MAP_FAILED)
				goto oom;

			new->page = page;
			new->index = index;
			/*
			  While the pages returned by mmap() will be
			  zeroed by the kernel, the page table entry
			  received may be an old recycled one, so
			  let's clear the bitmap.
			*/
			memset(new->bitmap, 0, sizeof(new->bitmap));

			// Insert in the multi level page table
			middle_table_insert(&state->all_pages, new, page,
					    malloc_user_va_space_bits,
					    MIDDLE_PAGE_TYPE_SMALL);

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
				".rnd=%lx\n",
				index, new, new->page,
				new->access_randomizer_state);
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
	init_once();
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

	init_once();

	DPRINTF("malloc_usable_size(%p)\n", ptr);
	unsigned long address = (unsigned long)ptr;
	unsigned long page_address = address & PAGE_MASK;

	// Find the page in the multi level page table
	// TODO separate mutexes for large pages and page table entries?
	pthread_mutex_lock(&malloc_lock);
	void **entry = middle_table_find(&state->all_pages, page_address,
					 malloc_user_va_space_bits);
	if (!entry) {
		// Not found, maybe a bug in the calling program?
		// TODO Optionally just ignore the error?
		fprintf(stderr, "malloc_usable_size: %p not found!\n", ptr);
		abort();
	}

	int type = (unsigned long)*entry & ~MIDDLE_PAGE_TYPE_MASK;
	if (type == MIDDLE_PAGE_TYPE_SMALL) {
		struct small_pagelist *p =
			(void *)((unsigned long)*entry &
				 MIDDLE_PAGE_TYPE_MASK);

		// Recover randomization, reserve the canary
		unsigned long offset = address &
			((1UL << (p->index + MIN_ALLOC_BITS)) - 1);
		ret = (1UL << (p->index + MIN_ALLOC_BITS)) - offset -
		      canary_bytes(p->index);
	} else {
		struct large_pagelist *p =
			(void *)((unsigned long)*entry &
				 MIDDLE_PAGE_TYPE_MASK);

		// Recover randomization
		unsigned long offset = address & ~PAGE_MASK;
		ret = PAGE_ALIGN_UP(p->size) - offset;
	}
	// TODO more mutexes
	pthread_mutex_unlock(&malloc_lock);
finish:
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

	init_once();

	DPRINTF("free(%p)\n", ptr);
	unsigned long address = (unsigned long)ptr;
	unsigned long page_address = address & PAGE_MASK;

	// Find the page in the multi level page table
	// TODO separate mutexes for large pages and page table entries?
	pthread_mutex_lock(&malloc_lock);
	void **entry = middle_table_find(&state->all_pages, page_address,
					 malloc_user_va_space_bits);
	if (!entry) {
		// Not found, maybe a bug in the calling program?
		// TODO Optionally just ignore the error?
		fprintf(stderr, "free: %p not found!\n", ptr);
		abort();
	}

	int type = (unsigned long)*entry & ~MIDDLE_PAGE_TYPE_MASK;
	if (type == MIDDLE_PAGE_TYPE_SMALL) {
		struct small_pagelist *p =
			(void *)((unsigned long)*entry &
				 MIDDLE_PAGE_TYPE_MASK);
		unsigned int i = p->index;
		unsigned int bits = bitmap_bits(1 << (i + MIN_ALLOC_BITS));
		unsigned int slot = (address & ~PAGE_MASK) >>
			(i + MIN_ALLOC_BITS);
		bool was_full = bitmap_is_full(p->bitmap, bits);

		// Check the canary of this slab
		check_slot_canary(p, i, slot);

		bitmap_clear(p->bitmap, slot);

		// Refill the freed slab with its pattern
		fill_slot_junk(p, i, slot);

		/*
		  Sweep the whole page: verify the canaries of all
		  live slabs and the patterns of all free slabs.
		*/
		sweep_page(p, i);

		if (bitmap_is_empty(p->bitmap, bits)) {
			unsigned long lower_guard, upper_guard;
			get_guard_sizes((unsigned long)p->page,
					PAGE_SIZE, &lower_guard,
					&upper_guard);
			// Immediately unmap pages
			DPRINTF("unmap small %p (guards %lu+%lu)\n",
				p->page, lower_guard, upper_guard);
			int r = munmap(
				(void *)((unsigned long)p->page -
					 lower_guard),
				PAGE_SIZE + lower_guard + upper_guard);
			if (r < 0) {
				perror("munmap");
				abort();
			}

			// Remove from the multi level page table
			middle_table_delete(&state->all_pages, page_address,
					    malloc_user_va_space_bits);

			// Update doubly linked global list
			if (p->prev == NULL)
				state->small_pages[i] = p->next;
			else
				p->prev->next = p->next;
			if (p->next)
				p->next->prev = p->prev;

			// Update the free slabs list
			small_free_pages_remove(i, p);

			pagetable_free(&state->pagetables, p);
		} else if (was_full) {
			/*
			  The page was full before this free(): add it
			  to the free slabs list.
			*/
			small_free_pages_add(i, p);
		}
	} else {
		struct large_pagelist *p =
			(void *)((unsigned long)*entry &
				 MIDDLE_PAGE_TYPE_MASK);

		// Immediately unmap all freed memory
		size_t real_size = PAGE_ALIGN_UP(p->size);
		unsigned long lower_guard, upper_guard;
		get_guard_sizes((unsigned long)p->page, real_size,
				&lower_guard, &upper_guard);
		DPRINTF("unmap large %p +%lu + guards %lu+%lu\n", p->page,
			p->size, lower_guard, upper_guard);
		int r;
		if (p->hugepage_size) {
			r = munmap(p->page, real_size);
			/* LCOV_EXCL_START */
			if (r < 0) {
				perror("munmap hugepage data");
				abort();
			}
			/* LCOV_EXCL_STOP */
			r = munmap((void *)((unsigned long)p->page - lower_guard),
				   lower_guard);
			/* LCOV_EXCL_START */
			if (r < 0) {
				perror("munmap lower guard");
				abort();
			}
			/* LCOV_EXCL_STOP */
			r = munmap((void *)((unsigned long)p->page + real_size),
				   upper_guard);
			/* LCOV_EXCL_START */
			if (r < 0) {
				perror("munmap upper guard");
				abort();
			}
			/* LCOV_EXCL_STOP */
		} else {
			r = munmap(
				(void *)((unsigned long)p->page - lower_guard),
				real_size + lower_guard + upper_guard);
			/* LCOV_EXCL_START */
			if (r < 0) {
				perror("munmap");
				abort();
			}
			/* LCOV_EXCL_STOP */
		}

		// Remove from the multi level page table
		middle_table_delete(&state->all_pages, page_address,
				    malloc_user_va_space_bits);

		state->large_count--;

		pagetable_free(&state->pagetables,
			       (struct small_pagelist *)p);
	}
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

	init_once();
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

	init_once();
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

	init_once();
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

	init_once();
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

	init_once();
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

	init_once();
	return aligned_alloc(alignment, size);
}

/*
  Obsolete. See manual page for valloc(). Locking is
  handled by aligned_alloc().
*/
void *valloc(size_t size) {
	if (malloc_passthrough)
		return libc_valloc(size);

	init_once();
	return aligned_alloc(PAGE_SIZE, size);
}

/*
  Obsolete. See manual page for pvalloc(). Locking is
  handled by aligned_alloc().
*/
void *pvalloc(size_t size) {
	if (malloc_passthrough)
		return libc_pvalloc(size);

	init_once();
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

#if !LIBC
/*
  Deterministic self test for the multi level page tables. Real
  page table entries are inserted with fake low page addresses:
  real pages are never mapped below 1 MiB, so the fake pages can't
  collide with them. The addresses collide in the high address
  bits, so the expansion of middle tables and their collapsing on
  deletion are exercised.
*/
static void middle_table_test(void) {
	static const unsigned long addr[] = { 0x10000, 0x11000, 0x12000,
					      0x90000 };
	void *entries[sizeof(addr) / sizeof(addr[0])];
	unsigned int count = sizeof(addr) / sizeof(addr[0]);

	// The first entry is a large page, the rest are small pages
	entries[0] = pagetable_new(&state->pagetables,
				   sizeof(struct small_pagelist));
	assert(entries[0]);
	((struct large_pagelist *)entries[0])->page = (void *)addr[0];
	((struct large_pagelist *)entries[0])->size = PAGE_SIZE;
	((struct large_pagelist *)entries[0])->hugepage_size = 0;
	middle_table_insert(&state->all_pages, entries[0],
			    (void *)addr[0], malloc_user_va_space_bits,
			    MIDDLE_PAGE_TYPE_LARGE);

	for (unsigned int i = 1; i < count; i++) {
		entries[i] = pagetable_new(&state->pagetables,
					   sizeof(struct small_pagelist));
		assert(entries[i]);
		((struct small_pagelist *)entries[i])->page =
			(void *)addr[i];
		((struct small_pagelist *)entries[i])->index = 0;
		middle_table_insert(&state->all_pages, entries[i],
				    (void *)addr[i],
				    malloc_user_va_space_bits,
				    MIDDLE_PAGE_TYPE_SMALL);
	}

	pagetables_dump("post middle table insert");

	// Every entry must be found, and no other page
	for (unsigned int i = 0; i < count; i++) {
		void **entry = middle_table_find(
			&state->all_pages, addr[i],
			malloc_user_va_space_bits);

		assert(entry);
		assert(((unsigned long)*entry &
			~MIDDLE_PAGE_TYPE_MASK) ==
		       (i == 0 ? MIDDLE_PAGE_TYPE_LARGE :
				  MIDDLE_PAGE_TYPE_SMALL));
		assert((void *)((unsigned long)*entry &
				MIDDLE_PAGE_TYPE_MASK) == entries[i]);
	}
	assert(!middle_table_find(&state->all_pages, 0x15000,
				  malloc_user_va_space_bits));

	/*
	  Deleting all entries must collapse the middle tables. The
	  lone page in the upper middle table is deleted first: the
	  lower middle table of the other pages is then the only
	  entry left, and it must be kept instead of hoisted,
	  because it is indexed with the shift of its own level.
	*/
	static const unsigned int del_order[] = { 3, 0, 1, 2 };

	for (unsigned int k = 0; k < count; k++) {
		unsigned int i = del_order[k];

		middle_table_delete(&state->all_pages, addr[i],
				    malloc_user_va_space_bits);
		assert(!middle_table_find(&state->all_pages, addr[i],
					  malloc_user_va_space_bits));

		// The remaining pages must still be found
		for (unsigned int j = k + 1; j < count; j++)
			assert(middle_table_find(
				&state->all_pages, addr[del_order[j]],
				malloc_user_va_space_bits));
	}

	// The multi level page table and the middle page table pool
	// must be empty: the pool page must have been unmapped
	assert(!state->all_pages);
	assert(!state->middle_pagetables);
	assert(!state->middle_pagetable_free_pages);

	for (unsigned int i = 0; i < count; i++)
		pagetable_free(&state->pagetables, entries[i]);
}

/*
  Verify that scramble_index() produces a permutation: every slot of
  the search order must be visited exactly once, or free slots could
  be missed.
*/
static void scramble_test(void) {
	// Slot counts from two slots per page up to a full page of
	// smallest slots
	for (unsigned int bits = 1; bits <= 8; bits++) {
		unsigned int max = 1u << bits;
		bool seen[256];
		struct scramble_state scramble;
		unsigned long state;

		get_random(&state, sizeof(state));
		scramble_init(&scramble, max, state);
		memset(seen, 0, sizeof(seen));
		for (unsigned int i = 0; i < max; i++) {
			unsigned int scrambled =
				scramble_index(i, &scramble);
			assert(scrambled < max);
			assert(!seen[scrambled]);
			seen[scrambled] = true;
		}
	}
}

static void hugepage_options_test(void) {
	enum hugepage_mode mode;

	assert(parse_hugepages("off", &mode) && mode == HUGEPAGES_OFF);
	assert(parse_hugepages("0", &mode) && mode == HUGEPAGES_OFF);
	assert(parse_hugepages("thp", &mode) && mode == HUGEPAGES_THP);
	assert(parse_hugepages("1", &mode) && mode == HUGEPAGES_THP);
	assert(parse_hugepages("2m", &mode) && mode == HUGEPAGES_2MB);
	assert(parse_hugepages("2M", &mode) && mode == HUGEPAGES_2MB);
	assert(parse_hugepages("2", &mode) && mode == HUGEPAGES_2MB);
	assert(parse_hugepages("2097152", &mode) && mode == HUGEPAGES_2MB);
	assert(parse_hugepages("1g", &mode) && mode == HUGEPAGES_1GB);
	assert(parse_hugepages("1G", &mode) && mode == HUGEPAGES_1GB);
	assert(parse_hugepages("1073741824", &mode) && mode == HUGEPAGES_1GB);
	assert(!parse_hugepages("invalid", &mode));
	assert(get_hugepage_size(HUGEPAGES_OFF, HUGE_2MB_SIZE) == 0);
	assert(get_hugepage_size(HUGEPAGES_2MB, 0) == 0);
	assert(get_hugepage_size(HUGEPAGES_THP, HUGE_2MB_SIZE) ==
	       HUGE_2MB_SIZE);
	assert(get_hugepage_size(HUGEPAGES_2MB, HUGE_2MB_SIZE) ==
	       HUGE_2MB_SIZE);
	assert(get_hugepage_size(HUGEPAGES_2MB, HUGE_2MB_SIZE + PAGE_SIZE) == 0);
	assert(get_hugepage_size(HUGEPAGES_1GB, HUGE_1GB_SIZE) ==
	       HUGE_1GB_SIZE);
	assert(get_hugepage_size(HUGEPAGES_1GB, HUGE_2MB_SIZE) == 0);
	enum hugepage_mode saved_mode = malloc_hugepages;
	check_hugepages("invalid");
	assert(malloc_hugepages == saved_mode);
}

#ifdef HUGEPAGE_TEST_SHIM
void hugepage_test_arm(void);
void hugepage_test_disarm(void);
#endif

static void hugepage_allocation_test(void) {
	size_t requested_size = malloc_hugepages == HUGEPAGES_1GB ?
		HUGE_1GB_SIZE : HUGE_2MB_SIZE;
	size_t size = get_hugepage_size(malloc_hugepages, requested_size);
	if (size != requested_size || malloc_passthrough)
		return;

	char saved_fill_junk = malloc_fill_junk;
	malloc_fill_junk = '\0';
	void *ptr = NULL;
#ifdef HUGEPAGE_TEST_SHIM
	hugepage_test_arm();
#endif
	int r = posix_memalign(&ptr, size, size);
	if (r == ENOMEM && size == HUGE_1GB_SIZE) {
#ifdef HUGEPAGE_TEST_SHIM
		hugepage_test_disarm();
#endif
		malloc_fill_junk = saved_fill_junk;
		return;
	}
	assert(r == 0 && ptr);
	check_align(ptr, size);
	((char *)ptr)[0] = 1;
	((char *)ptr)[size - 1] = 2;
	free(ptr);
#ifdef HUGEPAGE_TEST_SHIM
	hugepage_test_disarm();
#endif
	malloc_fill_junk = saved_fill_junk;
}
#endif // !LIBC

int main(void) {
#if !LIBC
	hugepage_options_test();
	/*
	  In passthrough mode the state is not initialized, so the
	  self test of the multi level page tables can't run.
	*/
	if (!malloc_passthrough)
		middle_table_test();

	scramble_test();
#endif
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
	  accept either ENOMEM or a correctly aligned pointer. The
	  alignment is read through a volatile variable so that the
	  compiler can't see it as an oversized constant and warn.
	*/
	volatile size_t huge_alignment =
		(size_t)1024 * 1024 * 1024 * 1024 * 1024;

	ptr = aligned_alloc(huge_alignment, 8192);
	if (ptr) {
		check_align(ptr, huge_alignment);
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
	hugepage_allocation_test();
#ifdef PROFILE_DIR
#if EXPECT_PROFILE_CHANGE
	assert(malloc_debug == true);
	assert(malloc_fill_junk == 'X');
	assert(malloc_strict_malloc0 == true);
	assert(malloc_strict_posix_memalign_errno == true);
	assert(malloc_debug_stats == true);
	assert(malloc_hugepages == HUGEPAGES_2MB);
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
