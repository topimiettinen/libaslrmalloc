# libaslrmalloc
[![Build CI](https://github.com/topimiettinen/libaslrmalloc/workflows/GitHub%20CI/badge.svg)](https://github.com/topimiettinen/libaslrmalloc/actions?query=workflow%3A%22GitHub+CI%22)
[![CodeFactor](https://www.codefactor.io/repository/github/topimiettinen/libaslrmalloc/badge)](https://www.codefactor.io/repository/github/topimiettinen/libaslrmalloc)
[![CodeQL](https://github.com/topimiettinen/libaslrmalloc/workflows/CodeQL/badge.svg)](https://github.com/topimiettinen/libaslrmalloc/actions?query=workflow%3ACodeQL)
[![codecov](https://codecov.io/github/topimiettinen/libaslrmalloc/graph/badge.svg?token=VGUPZCO4N4)](https://codecov.io/github/topimiettinen/libaslrmalloc)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=topimiettinen_libaslrmalloc&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=topimiettinen_libaslrmalloc)
[![OpenSSF Best Practices](https://bestpractices.coreinfrastructure.org/projects/6732/badge)](https://bestpractices.coreinfrastructure.org/projects/6732)
[![OpenSSF
Scorecard](https://api.securityscorecards.dev/projects/github.com/topimiettinen/libaslrmalloc/badge)](https://securityscorecards.dev/viewer/?platform=github.com&org=topimiettinen&repo=libaslrmalloc)

`libaslrmalloc` is a LD_PRELOADed library which replaces `malloc()` and other memory allocation functions from C library.
The main design goal is not performance or memory consumption but to increase address space
layout randomization ([ASLR](https://en.wikipedia.org/wiki/Address_space_layout_randomization)), hence the name.
This is achieved by not trying to keep the pages together, forcing the kernel to map
pages at random addresses and unmapping old memory immediately when possible.

The amount of ALSR depends on processor type, size of allocation and possible user specified alignment (`posix_memalign()`).

Assuming a processor with 48 bits of virtual address space (47 is available to user applications) and no extra alignment restrictions:
Size | Lowest randomized bit | Total
---:|---:|---:
16 | 4 | 43
32 | 5 | 42
64 | 6 | 41
128 | 7 | 40
256 | 8 | 39
512 | 9 | 38
1024 | 10 | 37
2048 | 11 | 36
4096+ | 12 | 35

In addition, if the allocation is between the above sizes, the extra space is used to randomize the start address (within alignment restrictions).
For example, 1600 bytes fit in a slab of 2048 bytes. There's extra space of 2048 - 1600 = 448 bytes to randomize the start of the
allocation, but alignment needs to be taken care of as well.
For 16 bytes (default) alignment, 448 / 16 = 28 different random positions are possible, yielding fractional randomization of 4.8 bits.

aarch64 (64 bit ARM) is also supported: the number of user usable virtual address bits (39, 48 or 52) is probed with `mmap()` at startup. Unlike on x86_64, all of the bits are available to user space, giving one extra bit of entropy per allocation.

The library assumes a page size of 4096 bytes. If the kernel uses a different page size (for example aarch64 with 16 KiB or 64 KiB pages), the library falls back to passthrough mode, forwarding all allocations to the C library's implementations.

`libaslrmalloc` has also the following features:
* consumes kernel randomness for every page address, with a `getrandom()` syscall per draw on older systems (on Linux 6.11 and glibc 2.41 or newer, the vDSO serves it without a syscall)
* fragments memory layout, consuming more memory in kernel page tables
* trashes caches, slowing down the system
* also buggy

Reading the [design document](/DESIGN.md) may present more complete view.

[![SPDX-License-Identifier: LGPL-2.1-or-later](https://img.shields.io/static/v1?label=SPDX-License-Identifier&message=LGPL-2.1-or-later&color=blue&logo=open-source-initiative&logoColor=white&logoWidth=10&style=flat-square)](LICENSE-LGPL-2.1-or-later.txt)
[![SPDX-License-Identifier: BSD-3-Clause](https://img.shields.io/static/v1?label=SPDX-License-Identifier&message=BSD-3-Clause&color=blue&logo=open-source-initiative&logoColor=white&logoWidth=10&style=flat-square)](LICENSE-BSD-3-Clause.txt)

`libaslrmalloc` is licensed with either [LGPL 2.1 (or later)](LICENSE-LGPL-2.1-or-later.txt) or [BSD 3-clause](LICENSE-BSD-3-Clause.txt) licenses.
The top-level LICENSE-* files contain the license texts.
SPDX License Identifiers can be found in source files.

## Build

```bash
$ sudo apt-get install build-essential meson
$ meson setup builddir/
$ meson compile -C builddir/ -v
```

## Install

### Debian

```bash
$ dpkg-buildpackage --no-sign
$ sudo dpkg -i ../libaslrmalloc1_1-1_amd64.deb
```

### Fedora

```bash
$ sudo dnf install rpm-build rpmdevtools
$ rpmdev-setuptree
$ spectool -g -C ~/rpmbuild/SOURCES fedora/libaslrmalloc.spec
$ rpmbuild -bb fedora/libaslrmalloc.spec
$ sudo dnf install ~/rpmbuild/RPMS/x86_64/libaslrmalloc-*.rpm
```

### Arch

The repository includes a `PKGBUILD`, which builds and installs the current `master`:

```bash
$ cd arch
$ makepkg -si
```

## Usage

Set the environment variable `LD_PRELOAD` to the path to `libaslrmalloc` before starting the program.
Example: `LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1 gedit`

To make this easier, `libaslrmalloc` comes with a program called `libaslrmallocrun`
which sets this environment variable for you: `libaslrmallocrun gedit`

Alternatively you can add `/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1` to `/etc/ld.so.preload`.
This activates `libaslrmalloc` for all programs on your system including SUID programs (for which `LD_PRELOAD` is ignored).
Only programs in containers such as flatpaks will not use `libaslrmalloc`.

### with systemd

Create a drop-in configuration and add

```
Environment=LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1
```

### with Firejail

Create a .local and add

```
env LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1
```

Note also that you can not use `LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1 program`
if program is a symlink to firejail created by firecfg.

## Environment

`libaslrmalloc` understands the following environment variables:

- `LIBASLRMALLOC_DEBUG`: Boolean: Enable debugging.
- `LIBASLRMALLOC_FILL_JUNK`: Character: Can be used to change the fill character or to disable filling if set to an empty string.
- `LIBASLRMALLOC_PASSTHROUGH`: Boolean: Forward function calls to the libc implementations.
- `LIBASLRMALLOC_STATS`: Boolean: Enable statistics.
- `LIBASLRMALLOC_STRICT_MALLOC0`: Boolean: `malloc(0)` will return `NULL`.
- `LIBASLRMALLOC_STRICT_POSIX_MEMALIGN_ERRNO`: Boolean: `posix_memalign()` will restore the old errno in case of an error.
- `LIBASLRMALLOC_CANARY`: Boolean: Detect buffer overflows with per-slab canaries (default: enabled).
- `LIBASLRMALLOC_WAF_CHECK`: Boolean: Detect writes after `free()` (default: enabled).
- `LIBASLRMALLOC_HUGEPAGES`: Huge-page policy (default: `off`), as described below.

The value of boolean variables should be one of `1`, `y`, `yes` or
`true` for enabling a feature, or `0`, `n`, `no` or `false` to disable
it.

`LIBASLRMALLOC_HUGEPAGES` accepts `off` (`0`), `thp` (`1`), `2m` (`2` or
`2097152`), and `1g` (`1073741824`). `thp` advises the kernel to use 2 MiB
transparent huge pages with `MADV_HUGEPAGE`; `2m` and `1g` request explicit
HugeTLB pages of those sizes. Explicit HugeTLB requires an administrator
configured reserved pool and is not guaranteed to be available.

Huge-page handling is limited to large allocations whose requested size is an
exact multiple of the selected page size. Other allocations, internal metadata,
and allocations for which HugeTLB fails use the normal mapping path. Explicit
HugeTLB data mappings have separate normal-page guards and are unmapped
separately on `free()`. The default `off` mode preserves the existing behavior.

Environment variables aren't used if secure execution is required (e.g. SUID programs).

## Profiles
`libaslrmalloc` automatically loads a profile named `app.profile` using the name of the application.
The profiles are loaded from directories
`/usr/lib/libaslrmalloc/profiles` (distro), `/etc/libaslrmalloc/profiles` (local admin),
and if the program isn't setuid or setgid,
$XDG_CONFIG_HOME/libaslrmalloc/profiles (or $HOME/.config/libaslrmalloc/profiles).

If an application specific profile doesn't exist, 'default.profile' is
loaded instead from the directories, but dropping path component
'profiles': `/usr/lib/libaslrmalloc/default.profile` and so forth.

The settings in the profile are same as with the environment variables but without the prefix and lowercase, for example:

```
debug=1
fill_junk=X
stats=y
strict_malloc0=yes
strict_posix_memalign_errno=true
hugepages=2m
```

or

```
passthrough=true
```

## Examples

The example below disable kernel's ASLR to see the difference:
```bash
$ cat /proc/sys/kernel/randomize_va_space
0
```
Left: `vi` uses glibc `malloc()`, which typically uses heap only.
Right: `libaslrmalloc` has randomized the memory allocations over the address space and there's no heap.
![image](https://user-images.githubusercontent.com/18518033/136421943-0bc63685-17b4-42af-8ae1-73618bbafd2a.png)

Show statistics on slab use in TSV format:
```bash
$ LIBASLRMALLOC_STATS=1 LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libaslrmalloc.so.1 gnome-system-monitor
Size    Count
16      154
32      482
64      329
128     1245
256     2146
512     6486
1024    3178
2048    1234
4096    2423
```
## Comparison

The features of `libaslrmalloc` compared with hardened and non-hardened allocators, based on the documentation of each project:

| Allocator | Design goal | Allocation randomization | Guard pages | Metadata | Overflow detection | Use-after-free protection | Freed memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **libaslrmalloc** | maximal ASLR | per allocation, nearly the whole user address space | every page, 2 MiB around large | out-of-band page tables | canaries (optional) | immediate unmapping, reuse needs a new random draw, write-after-free check (optional) | junk fill |
| [hardened_malloc](https://github.com/GrapheneOS/hardened_malloc) | hardening | random region bases and slot selection | between slabs and around metadata | out-of-band, randomized location | slab canaries | quarantine | zeroed |
| [PartitionAlloc](https://chromium.googlesource.com/chromium/src/+/HEAD/base/allocator/partition_allocator/PartitionAlloc.md) | hardening (Chromium) | – | around partitions and direct mappings | out-of-line region, encoded freelist pointers | – | quarantine with [BackupRefPtr](https://chromium.googlesource.com/chromium/src/+/HEAD/base/memory/raw_ptr.md) | poisoned while quarantined |
| [Scudo](https://llvm.org/docs/ScudoHardenedAllocator.html) | hardening (Android) | randomized block placement | around secondary allocations | in-band chunk header, checksummed | – | quarantine (off by default) | optional zero or pattern fill |
| [OpenBSD malloc](https://man.openbsd.org/malloc) | hardening | – | after page sized and larger allocations | external page info | canaries | delayed reuse, immediate with U | junk fill |
| [musl malloc (mallocng)](https://github.com/richfelker/mallocng-draft) | hardening, small code | kernel mmap ASLR, offset cycling in slots | metadata areas only | mostly out-of-band | zero byte check at realloc/free | stale frees trapped, slot offset cycling | – |
| [glibc malloc](https://man7.org/linux/man-pages/man3/malloc.3.html) | general purpose | heap base ASLR | – | in-band chunk headers | – | – | optional `MALLOC_PERTURB_` |
| [jemalloc](https://github.com/jemalloc/jemalloc) | performance, fragmentation | – | – | out-of-band extent records | – | – | optional junk fill or zeroing |
| [tcmalloc](https://google.github.io/tcmalloc/) | performance | – | sampled allocations only ([GWP-ASan](https://google.github.io/tcmalloc/gwp-asan.html)) | central page map | – | – | – |
| [mimalloc](https://github.com/microsoft/mimalloc) | performance | random free list order and blocks (secure mode) | metadata (secure mode, pages with `MI_SECURE_FULL`) | separate metadata area, free lists in-band (encoded in secure mode) | – | – | – |

Notes:

* The table simplifies: most features are build or runtime options rather than always-on defaults. hardened_malloc enables most of its features by default, Scudo's quarantine is off by default, mimalloc's secure mode is a separate build (`-DMI_SECURE=ON`) and tcmalloc's guard pages protect only a small sampled subset of allocations.
* The Metadata column describes the primary bookkeeping; most allocators additionally store free list pointers inside freed objects.
* The hardened allocators focus on preventing exploitation of heap errors. libaslrmalloc instead maximizes the entropy of allocation addresses and doesn't try to prevent exploitation otherwise.
* Performance is not directly comparable: libaslrmalloc deliberately trades performance and memory usage for ASLR, see [PERFORMANCE.md](PERFORMANCE.md).

## Performance
The costs of `malloc()`, `free()` and `malloc_usable_size()` don't grow with the number of live pages: `malloc()` finds a page with a free slab from per size class lists, `free()` and `malloc_usable_size()` find the page of a pointer with a few multi level page table lookups and freeing the page table entries is constant time. The benchmark methodology and measurements are documented in [PERFORMANCE.md](PERFORMANCE.md).

- Performance is enough to run entire system with `/etc/ld.so.preload` forcing `libaslrmalloc` everywhere, with some patience.
- System services seem to run completely fine. They aren't usually performance critical and they may use memory allocations very sparingly.
- For desktop apps, in some cases there's only a small noticeable (less than few seconds) delay on startup, but after that the programs run normally.
- With some programs there are also small pauses or slowness during execution.
- Thunderbird doesn't start.
- Firefox uses an internal allocation library and can't benefit from the library.
- Chromium crashes.
- 0ad starts very fast, but crashes later.
- 32 bit applications like Steam are not supported (and Steam also uses Chromium).

## Contribute

GitHub pull requests should be used for enhancements and new features. Bugs and other feedback should be reported as GitHub issues.

Please follow the existing coding style.

When adding new code, new automated tests should be added to keep code test coverage high.
It's OK not to test all kernel related issues and some assertions for internal errors can't be tested.
Low memory tests could be added in the future to test further code paths.

## Releases

Releases are identified with [SemVer](https://semver.org/) git tags
and documented in [NEWS.md](NEWS.md).

## Security and vulnerability reporting policy

See [SECURITY.md](SECURITY.md).
