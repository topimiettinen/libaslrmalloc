#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#ifndef MAP_HUGE_SHIFT
#define MAP_HUGE_SHIFT 26
#endif
#ifndef MAP_HUGE_MASK
#define MAP_HUGE_MASK 0x3f
#endif

extern void *__real_mmap(void *addr, size_t length, int prot, int flags,
			 int fd, off_t offset);
extern int __real_munmap(void *addr, size_t length);
extern int __real_madvise(void *addr, size_t length, int advice);

enum hugepage_scenario {
	HUGEPAGE_SUCCESS,
	HUGEPAGE_DATA_ERROR,
	HUGEPAGE_OOM_ERROR,
	HUGEPAGE_THP_ERROR,
	HUGEPAGE_LOWER_ERROR,
	HUGEPAGE_UPPER_ERROR
};

enum hugepage_phase {
	HUGEPAGE_PHASE_IDLE,
	HUGEPAGE_PHASE_LOWER,
	HUGEPAGE_PHASE_UPPER,
	HUGEPAGE_PHASE_ACTIVE,
	HUGEPAGE_PHASE_LOWER_CLEANUP,
	HUGEPAGE_PHASE_DATA_CLEANUP,
	HUGEPAGE_PHASE_FALLBACK,
	HUGEPAGE_PHASE_FREE_LOWER,
	HUGEPAGE_PHASE_FREE_UPPER,
	HUGEPAGE_PHASE_DONE
};

static enum hugepage_scenario scenario;
static enum hugepage_phase phase;
static bool initialized;
static bool armed;
static void *data;
static void *lower;
static void *upper;
static void *fallback;
static size_t data_size;
static size_t lower_size;
static size_t upper_size;
static size_t fallback_size;
static unsigned int huge_calls;
static unsigned int lower_calls;
static unsigned int upper_calls;
static bool data_mapped;
static bool lower_mapped;
static bool upper_mapped;
static bool data_unmapped;
static bool lower_unmapped;
static bool upper_unmapped;
static bool fallback_mapped;
static bool fallback_unmapped;

void hugepage_test_arm(void) {
	assert(!armed);
	armed = true;
}

void hugepage_test_disarm(void) {
	assert(armed);
	armed = false;
}

static void initialize_scenario(void) {
	/* Flawfinder: ignore */
	const char *value = getenv("LIBASLRMALLOC_TEST_HUGEPAGE_SHIM");

	assert(value);
	if (strcmp(value, "success") == 0)
		scenario = HUGEPAGE_SUCCESS;
	else if (strcmp(value, "data-error") == 0)
		scenario = HUGEPAGE_DATA_ERROR;
	else if (strcmp(value, "oom-error") == 0)
		scenario = HUGEPAGE_OOM_ERROR;
	else if (strcmp(value, "thp-error") == 0)
		scenario = HUGEPAGE_THP_ERROR;
	else if (strcmp(value, "lower-error") == 0)
		scenario = HUGEPAGE_LOWER_ERROR;
	else if (strcmp(value, "upper-error") == 0)
		scenario = HUGEPAGE_UPPER_ERROR;
	else
		assert(false);
	initialized = true;
}

static void *map_failed(void) {
	errno = ENOMEM;
	return MAP_FAILED;
}

void *__wrap_mmap(void *addr, size_t length, int prot, int flags,
		  int fd, off_t offset) {
	if ((flags & MAP_HUGETLB) && armed) {
		assert(phase == HUGEPAGE_PHASE_IDLE);
		initialize_scenario();
		huge_calls++;
		if (scenario == HUGEPAGE_DATA_ERROR ||
		    scenario == HUGEPAGE_OOM_ERROR) {
			phase = HUGEPAGE_PHASE_FALLBACK;
			return map_failed();
		}
		flags &= ~MAP_HUGETLB;
		flags &= ~(int)((unsigned int)MAP_HUGE_MASK << MAP_HUGE_SHIFT);
		void *ret = __real_mmap(addr, length, prot, flags, fd, offset);
		if (ret == MAP_FAILED)
			return ret;
		data = ret;
		data_size = length;
		data_mapped = true;
		phase = HUGEPAGE_PHASE_LOWER;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_LOWER) {
		lower_calls++;
		if (scenario == HUGEPAGE_LOWER_ERROR) {
			phase = HUGEPAGE_PHASE_DATA_CLEANUP;
			return map_failed();
		}
		void *ret = __real_mmap(addr, length, prot, flags, fd, offset);
		if (ret == MAP_FAILED)
			return ret;
		lower = ret;
		lower_size = length;
		lower_mapped = true;
		phase = HUGEPAGE_PHASE_UPPER;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_UPPER) {
		upper_calls++;
		if (scenario == HUGEPAGE_UPPER_ERROR) {
			phase = HUGEPAGE_PHASE_LOWER_CLEANUP;
			return map_failed();
		}
		void *ret = __real_mmap(addr, length, prot, flags, fd, offset);
		if (ret == MAP_FAILED)
			return ret;
		upper = ret;
		upper_size = length;
		upper_mapped = true;
		phase = HUGEPAGE_PHASE_ACTIVE;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_FALLBACK && !fallback_mapped) {
		if (scenario == HUGEPAGE_OOM_ERROR) {
			phase = HUGEPAGE_PHASE_DONE;
			return map_failed();
		}
		void *ret = __real_mmap(addr, length, prot, flags, fd, offset);
		if (ret != MAP_FAILED) {
			fallback = ret;
			fallback_size = length;
			fallback_mapped = true;
		}
		return ret;
	}

	return __real_mmap(addr, length, prot, flags, fd, offset);
}

void *__wrap_mmap64(void *addr, size_t length, int prot, int flags,
		    int fd, off_t offset) {
	return __wrap_mmap(addr, length, prot, flags, fd, offset);
}

int __wrap_madvise(void *addr, size_t length, int advice) {
	if (!armed || advice != MADV_HUGEPAGE)
		return __real_madvise(addr, length, advice);
	initialize_scenario();
	assert(scenario == HUGEPAGE_THP_ERROR);
	huge_calls++;
	phase = HUGEPAGE_PHASE_DONE;
	errno = EINVAL;
	return -1;
}

int __wrap_munmap(void *addr, size_t length) {
	if (phase == HUGEPAGE_PHASE_LOWER_CLEANUP) {
		assert(addr == lower && length == lower_size);
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		lower_unmapped = true;
		phase = HUGEPAGE_PHASE_DATA_CLEANUP;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_DATA_CLEANUP) {
		assert(addr == data && length == data_size);
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		data_unmapped = true;
		phase = HUGEPAGE_PHASE_FALLBACK;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_ACTIVE && addr == data) {
		assert(length == data_size);
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		data_unmapped = true;
		phase = HUGEPAGE_PHASE_FREE_LOWER;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_FREE_LOWER) {
		assert(addr == lower && length == lower_size);
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		lower_unmapped = true;
		phase = HUGEPAGE_PHASE_FREE_UPPER;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_FREE_UPPER) {
		assert(addr == upper && length == upper_size);
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		upper_unmapped = true;
		phase = HUGEPAGE_PHASE_DONE;
		return ret;
	}

	if (phase == HUGEPAGE_PHASE_FALLBACK && fallback_mapped &&
	    addr == fallback && length == fallback_size) {
		int ret = __real_munmap(addr, length);
		assert(ret == 0);
		fallback_unmapped = true;
		phase = HUGEPAGE_PHASE_DONE;
		return ret;
	}

	return __real_munmap(addr, length);
}

struct hugepage_expectation {
	unsigned int lower_calls;
	unsigned int upper_calls;
	bool data_mapped;
	bool lower_mapped;
	bool upper_mapped;
	bool data_unmapped;
	bool lower_unmapped;
	bool upper_unmapped;
	bool fallback_mapped;
	bool fallback_unmapped;
};

static const struct hugepage_expectation expectations[] = {
	[HUGEPAGE_SUCCESS] = { 1, 1, true, true, true, true, true, true,
		false, false },
	[HUGEPAGE_DATA_ERROR] = { 0, 0, false, false, false, false, false,
		false, true, true },
	[HUGEPAGE_OOM_ERROR] = { 0, 0, false, false, false, false, false,
		false, false, false },
	[HUGEPAGE_THP_ERROR] = { 0, 0, false, false, false, false, false,
		false, false, false },
	[HUGEPAGE_LOWER_ERROR] = { 1, 0, true, false, false, true, false,
		false, true, true },
	[HUGEPAGE_UPPER_ERROR] = { 1, 1, true, true, false, true, true,
		false, true, true },
};

static void verify(void) {
	const struct hugepage_expectation *expected = &expectations[scenario];
	bool valid = initialized;

	valid &= !armed;
	valid &= huge_calls == 1;
	valid &= phase == HUGEPAGE_PHASE_DONE;
	valid &= lower_calls == expected->lower_calls;
	valid &= upper_calls == expected->upper_calls;
	valid &= data_mapped == expected->data_mapped;
	valid &= lower_mapped == expected->lower_mapped;
	valid &= upper_mapped == expected->upper_mapped;
	valid &= data_unmapped == expected->data_unmapped;
	valid &= lower_unmapped == expected->lower_unmapped;
	valid &= upper_unmapped == expected->upper_unmapped;
	valid &= fallback_mapped == expected->fallback_mapped;
	valid &= fallback_unmapped == expected->fallback_unmapped;
	assert(valid);
}

__attribute__((constructor)) static void register_verification(void) {
	int ret = atexit(verify);
	assert(ret == 0);
}
