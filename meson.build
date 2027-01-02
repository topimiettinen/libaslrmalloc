# SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause

project('libaslrmalloc',
  'c',
  version: '1.0.0-rc2',
  meson_version: '>=0.56.0',
  license: ['LGPL-2.1-or-later', 'BSD-3-Clause'],
)

conf = configuration_data()
prefixdir = get_option('prefix')
libdir = prefixdir / 'lib'
sysconfdir = prefixdir / get_option('sysconfdir')
conf.set_quoted('LIBDIR', libdir)
conf.set_quoted('SYSCONFDIR', sysconfdir)
config_h = configure_file(
  output: 'config.h',
  configuration: conf,
)

cflags = ['-fno-builtin', '-Wall', '-Wextra']

if get_option('b_coverage') and meson.get_compiler('c').get_id() == 'gcc'
  # Neither GCC nor Clang defines __GCOV__ for gcov instrumentation:
  # provide our own macro for the test children to call __gcov_dump()
  cflags += ['-DASLRMALLOC_GCOV']
endif

dl = meson.get_compiler('c').find_library('dl')
threads = dependency('threads')
libaslrmalloc = shared_library('aslrmalloc',
  'libaslrmalloc.c',
  dependencies: [dl, threads],
  c_args: cflags,
  version: meson.project_version().split('-').get(0),
  install: true,
)

libaslrmallocrun = executable('libaslrmallocrun',
  'libaslrmallocrun.c',
  c_args: '-DLIBASLRMALLOC="@0@"'.format(
    libdir / libaslrmalloc.full_path().split('/')[-1]
  ),
  link_with: libaslrmalloc,
  install: true,
)

#
# Tests
#

test_profile_dir = meson.project_source_root() / 'tests'
test_1 = executable('test_1',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DPROFILE_DIR="@0@"'.format(test_profile_dir), '-DEXPECT_PROFILE_CHANGE'],
)
test('test_1', test_1, env: [
  'LIBASLRMALLOC_DEBUG=1',
  'LIBASLRMALLOC_FILL_JUNK=X',
  'LIBASLRMALLOC_STATS=y',
  'LIBASLRMALLOC_STRICT_MALLOC0=yes',
  'LIBASLRMALLOC_STRICT_POSIX_MEMALIGN_ERRNO=true',
  ]
)
test('test_1_b', test_1, env: [
  'LIBASLRMALLOC_PASSTHROUGH=1',
  ]
)

# Warning: test allocates 2^ROUNDS1 memory
test_2 = executable('test_2',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DDEBUG_2', '-DROUNDS1=10', '-DROUNDS2=16'],
)
test('test_2', test_2, env: ['LIBASLRMALLOC_FILL_JUNK='])

cat = find_program('cat')
preload = environment({'LD_PRELOAD': libaslrmalloc.full_path()})
test('test_3', cat, args: '/proc/self/maps', env: preload)

test_4 = executable('test_4',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DLIBC'],
)
test('test_4', test_4)

test_5 = executable('test_5',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DDEBUG_2', '-DROUNDS1=1', '-DROUNDS2=520'],
)
test('test_5', test_5)

# Test zero sized profile
test_6 = executable('test_6',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DROUNDS1=1', '-DROUNDS2=1',
  '-DPROFILE_DIR="@0@"'.format(test_profile_dir)],
)
test('test_6', test_6)
test('test_hugepages_2m', test_6, env: [
  'LIBASLRMALLOC_HUGEPAGES=2m',
])
test('test_hugepages_1g', test_6, env: [
  'LIBASLRMALLOC_HUGEPAGES=1g',
])
test('test_hugepages_thp', test_6, env: [
  'LIBASLRMALLOC_HUGEPAGES=thp',
])

test_hugepages_shim = executable('test_hugepages_shim',
  'libaslrmalloc.c',
  'tests/hugepages_shim.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DROUNDS1=1', '-DROUNDS2=1',
    '-DHUGEPAGE_TEST_SHIM'],
  link_args: [
    '-Wl,--wrap=mmap',
    '-Wl,--wrap=mmap64',
    '-Wl,--wrap=munmap',
    '-Wl,--wrap=madvise',
  ],
)
foreach scenario : ['success', 'data-error', 'lower-error', 'upper-error']
  test('test_hugepages_shim_' + scenario, test_hugepages_shim, env: [
    'LIBASLRMALLOC_HUGEPAGES=2m',
    'LIBASLRMALLOC_TEST_HUGEPAGE_SHIM=' + scenario,
  ])
endforeach
test('test_hugepages_shim_oom-error', test_hugepages_shim, env: [
  'LIBASLRMALLOC_HUGEPAGES=1g',
  'LIBASLRMALLOC_TEST_HUGEPAGE_SHIM=oom-error',
])
test('test_hugepages_shim_thp-error', test_hugepages_shim, env: [
  'LIBASLRMALLOC_DEBUG=1',
  'LIBASLRMALLOC_HUGEPAGES=thp',
  'LIBASLRMALLOC_TEST_HUGEPAGE_SHIM=thp-error',
])

# Test too large profile
test_7 = executable('test_7',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DROUNDS1=1', '-DROUNDS2=1',
  '-DPROFILE_DIR="@0@"'.format(test_profile_dir)],
)
test('test_7', test_7)

# Test passthrough profile
test_8 = executable('test_8',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DROUNDS1=1', '-DROUNDS2=1', '-DEXPECT_PASSTHROUGH',
  '-DPROFILE_DIR="@0@"'.format(test_profile_dir)],
)
test('test_8', test_8, env: [
  'LIBASLRMALLOC_DEBUG=0',
  'LIBASLRMALLOC_STATS=n',
  'LIBASLRMALLOC_STRICT_MALLOC0=no',
  'LIBASLRMALLOC_STRICT_POSIX_MEMALIGN_ERRNO=false',
  ]
)

# Test libaslrmallocrun
test_9 = executable('test_9',
  'libaslrmallocrun.c',
  c_args: '-DLIBASLRMALLOC="@0@"'.format(libaslrmalloc.full_path()),
  link_with: libaslrmalloc,
)
test('test_9a', test_9, args: ['cat', '/proc/self/maps'])
test('test_9b', test_9, should_fail: true, args: [])
test('test_9c', test_9, should_fail: true, args: ['/doesnotexist'])

# Test disabled canary and write-after-free checks
test_10 = executable('test_10',
  'libaslrmalloc.c',
  dependencies: dl,
  c_args: [cflags, '-DDEBUG', '-DROUNDS1=1', '-DROUNDS2=1'],
)
test('test_10', test_10, env: [
  'LIBASLRMALLOC_CANARY=0',
  'LIBASLRMALLOC_WAF_CHECK=0',
  ]
)

# Test canaries without junk filling
test('test_11', test_10, env: [
  'LIBASLRMALLOC_FILL_JUNK=',
  ]
)

# Multithreaded stress test: concurrent initialization, mixed
# allocation operations from multiple threads and cross-thread frees
test_threads = executable('test_threads',
  'tests/threads.c',
  'libaslrmalloc.c',
  dependencies: [dl, threads],
  c_args: cflags,
)
test('test_threads', test_threads, timeout: 120)
test('test_threads_passthrough', test_threads,
  env: ['LIBASLRMALLOC_PASSTHROUGH=1'], timeout: 120)

#
# Benchmarks
#
# Not run by the default `meson test`: use `meson test -C builddir/
# --benchmark`. The numbers are informational, only assertion
# failures fail the run. The production configuration (no -DDEBUG)
# is measured, and a second run with LIBASLRMALLOC_PASSTHROUGH=1
# provides a libc baseline with the same binary.
#
perf = executable('perf',
  'tests/perf.c',
  'libaslrmalloc.c',
  dependencies: [dl, threads],
  c_args: cflags,
)
benchmark('perf', perf, timeout: 300)
benchmark('perf-passthrough', perf,
  env: ['LIBASLRMALLOC_PASSTHROUGH=1'], timeout: 300)

#
# Fuzzing
#
fuzzing = get_option('fuzzing')
if fuzzing != 'off'
  # Rename the allocator symbols the same way as the DEBUG self test
  # builds, so that the fuzz target and the sanitizer runtimes keep
  # their own memory allocation functions.
  fuzz_cflags = [cflags,
    '-Dmalloc=xmalloc',
    '-Dmalloc_usable_size=xmalloc_usable_size',
    '-Dfree=xfree',
    '-Dcalloc=xcalloc',
    '-Drealloc=xrealloc',
    '-Dreallocarray=xreallocarray',
    '-Dposix_memalign=xposix_memalign',
    '-Daligned_alloc=xaligned_alloc',
    '-Dmemalign=xmemalign',
    '-Dvalloc=xvalloc',
    '-Dpvalloc=xpvalloc',
  ]
  fuzz_link_args = []

  if fuzzing == 'libfuzzer'
    fuzz_cflags += ['-fsanitize=fuzzer-no-link']
    fuzz_link_args = ['-fsanitize=fuzzer']
  else
    fuzz_cflags += ['-DSTANDALONE']
  endif

  fuzz = executable('fuzz',
    'tests/fuzz.c',
    'libaslrmalloc.c',
    dependencies: [dl, threads],
    c_args: fuzz_cflags,
    link_args: fuzz_link_args,
  )

  if fuzzing == 'standalone'
    # Deterministic pseudo random test: a crash fails the test suite.
    test('fuzz', fuzz, timeout: 120)
  endif
endif
