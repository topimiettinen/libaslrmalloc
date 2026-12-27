%global commit d35d7fb8d31475f6c68f7ea7c3dfa60066eacb8d
%global commitdate 20261227
%global shortcommit %(c=%{commit}; echo ${c:0:7})

Name:           libaslrmalloc
Version:        1.0.0~alpha
Release:        0.1.%{commitdate}git%{shortcommit}%{?dist}
Summary:        Malloc replacement library for maximum ASLR

License:        LGPL-2.1-or-later OR BSD-3-Clause
URL:            https://github.com/topimiettinen/libaslrmalloc
Source0:        %{url}/archive/%{commit}.tar.gz

BuildRequires:  meson >= 0.52.1
BuildRequires:  gcc


%description
libaslrmalloc is a LD_PRELOADed library which replaces malloc(), free(),
realloc() and calloc() from C library. The main design goal is not
performance or memory consumption but to increase address space layout
randomization (ASLR).


%prep
%autosetup -n %{name}-%{commit}


%build
%meson
%meson_build


%install
%meson_install


%check
%meson_test


%files
%doc README.md DESIGN.md PERFORMANCE.md
%license LICENSES/BSD-3-Clause.txt
%license LICENSES/LGPL-2.1-or-later.txt
%{_bindir}/libaslrmallocrun
%{_libdir}/libaslrmalloc.so
%{_libdir}/libaslrmalloc.so.1*


%changelog
* Sun Dec 27 2026 Topi Miettinen <toiwoton@gmail.com> - 1.0.0~alpha-0.1.20261227gitd35d7fb
- Update to current master: multi level page tables and constant time
  page table entry freeing
- Package libaslrmallocrun, the versioned library file and PERFORMANCE.md
- Use SPDX license expression and %%license, and drop the manual strip
  so debuginfo packages are generated

* Fri Oct 01 2021 rusty-snake - 0-1.20211001gitacea54c
- Adopt meson as build system

* Thu Sep 30 2021 rusty-snake - 0-1.20210927gita04fa0b
- Initial libaslrmalloc spec
