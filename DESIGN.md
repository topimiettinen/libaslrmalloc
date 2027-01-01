# Design

## Security

The first and foremost goal of the library is to maximize address space layout randomization
([ASLR](https://en.wikipedia.org/wiki/Address_space_layout_randomization)).
Other goals such as
- efficiency of memory use
- impacts to CPU page tables or caches
- kernel's ability to handle large number of VMAs
- performance of `malloc()`, `realloc()`, `free()` or other memory allocation functions
- usability on 32 bit systems due to heavy memory fragmentation
- portability

are really secondary. There are plenty of malloc libraries which only consider the efficiency, performance etc. issues
or retain heritage from small 32 bit systems, this isn't one of them. This library is for ASLR.

The goal is achieved by using small memory blocks and mapping them at random addresses.
Memory is also always unmapped immediately when possible in `realloc()` and `free()`,
so new allocations should be placed in newly randomized locations.
In contrast, many other malloc libraries keep the old allocations as caches.
Correctly written code should always expect that `realloc()` may move the memory and
the old memory may never be referenced after `realloc()` or `free()`.

## Specification

The purpose and operation of the allocation functions is described in detail in the manual pages:
- Linux/Glibc [malloc(3)](https://www.man7.org/linux/man-pages/man3/malloc.3.html), also describes `free()`, `calloc()`, `realloc()` and `reallocarray()`
- Linux/Glibc [malloc_usable_size(3)](https://www.man7.org/linux/man-pages/man3/malloc_usable_size.3.html)
- Linux/Glibc [posix_memalign(3)](https://www.man7.org/linux/man-pages/man3/posix_memalign.3.html), also describes `aligned_alloc()`
- Posix [malloc(3p)](https://www.man7.org/linux/man-pages/man3/malloc.3p.html), [free(3p)](https://www.man7.org/linux/man-pages/man3/free.3p.html),
[calloc(3p)](https://www.man7.org/linux/man-pages/man3/calloc.3p.html), [realloc(3p)](https://www.man7.org/linux/man-pages/man3/realloc.3p.html) and  [posix_memalign(3p)](https://www.man7.org/linux/man-pages/man3/posix_memalign.3p.html)

Glibc's [description](https://www.gnu.org/software/libc/manual/html_node/Replacing-malloc.html) how to replace the built-in allocator.

## Implementation
Small allocations are taken from slabs with sizes of 16, 32, 64, 128, 256, 512, 1024 or 2048 bytes.
All slabs in a page are same size. Slabs come from a single page, so slabs in different pages will not be in adjacent pages.
The slabs are not resized and multiple slabs can't be allocated together,
so if more memory is requested with `realloc()`, a new, larger slab is allocated.
A small bitmap in each page table entry is used to account allocations and deallocations for a slab page.
Entries are allocated from the bitmap in the order of a keyed permutation of the slot indexes:
a four round Feistel network over the smallest power of two index range, with the round keys
derived from a per page secret. Without the secret, the permutation can't be solved from a few
observed allocations, so previous or future allocations in the same slab page can't be
determined from observed addresses either.

Large allocations starting from 2049 bytes are allocated and freed at page granularity.

The page tables are allocated from a dedicated slab pool.
This means that the page tables will not be adjacent to memory given to the callers of the library.
As an exception, the main state occupies several smaller slabs, since it will never be freed.
The pages of the first pool are managed by the page table entry in their last slot, so
`pagetable_free()` finds the managing entry of a freed slot in constant time. The pages of the
other pool are managed by entries from the first pool, and the pages of both pools are kept in
doubly linked lists, so that an emptied page can also be removed without scanning.

The live pages are indexed with a multi level page table, a path compressed radix tree similar
to CPU page tables, keyed by the page address. A slot holds a pointer to a small or large page
table entry, or to a middle table of 64 slots, with the type identified by the lowest bits of
the pointer. A middle table is expanded only when two pages collide in the same slot, and a
middle table with only one leaf entry left is replaced by the entry, so leaf entries can be
at any level and the number of middle tables stays small. `free()` and `malloc_usable_size()` find the
page of a pointer with at most a few table lookups, without scanning hash table chains. The
middle tables are allocated from a separate internal slab pool.

The page tables of small slab pages also stay in per size class lists, and the pages with free
slabs in separate lists, so `malloc()` finds a page with a free slab without scanning the pages.

New memory is allocated with `mmap()` and the address of the new memory is randomized with `getrandom()`.
On Linux 6.11 and newer with glibc 2.41 and newer, `getrandom()` is served by the vDSO from
a per-thread ChaCha20 state without a syscall; on older systems it is a syscall per draw.
A userspace randomness pool is not implemented: the kernel and libc already provide it,
and duplicating it would add fork and thread safety risk.
Flag `MAP_FIXED_NOREPLACE` is used to avoid mapping new memory over an existing memory mapping.
If the kernel rejects the address, `mmap()` is retried with a new random address.
In the 47 bit address space available on many 64 bit processors, this should happen very rarely.
Depending on alignment restrictions (minimum default 16 bytes), also the low bits are randomized when possible.
Every mapping is surrounded by `PROT_NONE` guard pages, to keep other mappings from getting
too near. For large allocations the guards also fill the rest of the adjacent 2 MiB CPU page
table entries and one whole entry on each side: other mappings are kept at least 2 MiB away,
and the guards only affect the kernel's internal VMA structures, not CPU page tables.

Using this library on 32 bit systems may be a bad idea.

`sbrk()`/`brk()` is not used at all. This function returns predictable addresses and it should never be used.

The library will also aggressively unmap any `free()`d memory or if that is not possible,
fill the memory with non-zero bytes (inspired by BSD `malloc()` implementations).
This also applies to old memory in `realloc()`.
Unmapping and filling can help find use-after-free ([CWE-416](https://cwe.mitre.org/data/definitions/416.html)) bugs.
Filling can be turned off at runtime.

### Performance

The costs of `malloc()`, `free()` and `malloc_usable_size()` don't grow with the number of
live pages: `malloc()` finds a page with a free slab from the free slabs lists, `free()` and
`malloc_usable_size()` find the page of a pointer with a few multi level page table lookups,
and the page table entries are allocated from lists of pool pages with free slots and freed
in constant time. Mapping and unmapping a page also updates the multi level page table,
paying for the table insert or delete with the expansion or collapsing of the middle tables.

The remaining per page costs are deliberate security features: `getrandom()` is called for
every page address, every mapping is surrounded by guard pages, `free()` immediately unmaps
the page and sweeps the canaries and patterns of the whole page. The benchmark methodology
and measurements are documented in [PERFORMANCE.md](PERFORMANCE.md).

### Huge pages

Huge-page support is opt-in through `hugepages=` in a profile or
`LIBASLRMALLOC_HUGEPAGES` in the environment. The default is `off`. The `thp`
mode advises 2 MiB transparent huge pages for eligible data mappings. The `2m`
and `1g` modes request explicit 2 MiB or 1 GiB HugeTLB mappings instead.

Only large allocations whose requested size is an exact multiple of the
selected page size are eligible. Huge-page alignment is added to the normal
random address mask, so this opt-in mode can reduce address entropy. Internal
slabs and metadata always use normal pages. If an explicit HugeTLB mapping or
one of its guards cannot be mapped, the attempt is cleaned up and the allocation
falls back to the normal path. Explicit data mappings and their normal-page
guards are unmapped separately, while the default and THP paths retain the
usual single unmap operation.

### Canaries and write-after-free detection

Slabs of size classes of 64 bytes and larger have a canary at the end of the slab.
`malloc_usable_size()` doesn't include the canary, and a request which would not leave room
for the canary is served from the next larger size class (or, for the largest class, from a large
page allocation), so legal use of the whole usable size can never damage the canary.
Any overflow which would reach the next slab must pass through the canary, so overflows to
neighboring slabs are detected. The canary also reduces the range of the start address
randomization inside the slab by its size.

Freed slabs are filled with a per-slot pattern derived from a per-page secret with a
SplitMix64 mixer instead of a constant character, so an attacker can't hide writes after
`free()` by restoring the fill character. The canaries use the same secret. The secret is
stored in the out-of-band page table entry, never in the page itself, so an attacker who can
read or corrupt one slab can neither forge other canaries and patterns nor restore a pattern.

On every `free()` which touches a slab page, the whole page is swept: the canaries of all live
slabs and the patterns of all free slabs are verified. This catches overflows to and writes
after `free()` into any slab of the page at the next `free()`, not only when the damaged slab
itself is freed or reused. A slab is also verified when it is reused for a new allocation,
and the whole page is verified right before it is unmapped. On detection the library prints
an error message and calls `abort()`.

The features can be disabled with profile and environment options
`canary=` / `LIBASLRMALLOC_CANARY` and `waf_check=` / `LIBASLRMALLOC_WAF_CHECK`.
Setting `fill_junk=` / `LIBASLRMALLOC_FILL_JUNK` to an empty character disables the
write-after-free checks (but not the canaries). Size classes of 16 and 32 bytes don't have
canaries, because the canary would be a large fraction of the slab.

Some Glibc specific deviations (`malloc(0)`, `calloc(X, Y)` where X * Y == 0, `errno` handling of `posix_memalign()`) are configurable
to help portability to non-Glibc systems. For normal use, it's better to match Glibc in such cases.

### Previous implementations

[Wikipedia](https://en.wikipedia.org/wiki/C_dynamic_memory_allocation) covers several implementations.

- Glibc [Malloc Internals](https://sourceware.org/glibc/wiki/MallocInternals), [source](https://sourceware.org/git/?p=glibc.git;a=blob;f=malloc/malloc.c;h=2ba1fee144f5742daa0fdc72088f73d4c3049ffe;hb=HEAD)
- Musl [mallocng](https://git.musl-libc.org/cgit/musl/tree/src/malloc/mallocng/malloc.c)
- TCMalloc [Design](https://google.github.io/tcmalloc/design.html), [source](https://github.com/google/tcmalloc)
- Hardened malloc [source](https://github.com/GrapheneOS/hardened_malloc)
- OpenBSD malloc [man](https://man.openbsd.org/malloc), [source](https://cvsweb.openbsd.org/src/lib/libc/stdlib/malloc.c)

## TODO

Fix bugs.

Integration, packaging, CI etc.

For some loss of memory (which is secondary), further low bits of the start address could randomized always
(select larger slab size than requested, use extra space for randomization).

For x86-64, even the 16 bytes alignment could be made optional (are there any hard alignment restrictions? performance does not count).
Glibc uses 8 bytes alignment by default.

Statistics of real usage patterns should be considered. If an application is not using a lot of small allocations,
the slab mechanism could be dropped and full pages would be always allocated, so each allocation would be truly separate from others.
This wastes memory but could be acceptable with some applications.

Global state could be randomized a bit by splitting it to page table slab sized smaller pieces and allocating them randomly.

The design should be very easy to extend to multithreaded allocator: each thread would get it's own global state pointer (as thread local storage)
and own global structure, so there would be no locking issues.
Freeing memory from a different thread would not be possible or very hard.

Perhaps mutexes could be fine grained (one for internal page table, one for each small and one for the large page table).
The bottleneck could then be that then also page table allocator would need a mutex and it would be shared by all allocations.

Debugging could be more robust in multithread environment and early library startup.

On Intel CPUs, `pkey_mprotect()` could be used to protect internal structures with [pkeys](https://man7.org/linux/man-pages/man7/pkeys.7.html) (weakly).
