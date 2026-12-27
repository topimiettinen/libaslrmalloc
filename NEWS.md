<!-- Co-Developed: Vibe + GLM (Mistral AI) -->
# Release notes

## Version 1.0.0-rc2 (unreleased)

### Performance

- `malloc()`, `free()` and `malloc_usable_size()` no longer scale with
  the number of live pages: the pointer hash tables were replaced with
  multi level page tables, and allocating and freeing page table
  entries are now constant time operations.
- Searching for a small allocation slab with free slots no longer scans
  full slabs.
- Added benchmarks (`meson test --benchmark`) and performance
  documentation (`PERFORMANCE.md`).

### New features

- Optional allocation canaries and write-after-free checking
  (`LIBASLRMALLOC_CANARY` and `LIBASLRMALLOC_WAF_CHECK`).
- aarch64 support.
- Installation instructions for Debian, Fedora and Arch, including
  packaging files.
- Large allocations are surrounded by guards which fill the adjacent
  2 MiB CPU page table entries, keeping other mappings at least
  2 MiB away.

### Fixes

- `snprintf()` truncation checks for profile paths were off by one and
  the return value of `snprintf()` for the `$HOME` based profile path
  was ignored.
- The slab slot index scramble could be solved from a single observed
  allocation, contradicting the documented goal: replaced with a keyed
  permutation.

### Other changes

- Numerous CI and static analysis improvements: UBSan test job,
  SonarCloud and CodeQL updates, actionlint and zizmor linting.

## Version 1.0-rc1 (2023-08-12)

- Initial prerelease: `LD_PRELOAD`ed malloc replacement which
  increases address space layout randomization, with randomized offsets
  within allocations, application profiles, passthrough mode,
  libaslrmallocrun, meson build and RPM packaging.
