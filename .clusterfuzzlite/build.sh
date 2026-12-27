#!/bin/bash -eu
# Co-Developed: Vibe + GLM (Mistral AI)

# ClusterFuzzLite runs this inside the base builder image, with the
# sanitizer flags in $CFLAGS: meson picks them up from the
# environment for compiling, but not for linking the runtime into
# executables. Pass the sanitizer to meson too, and build only the
# fuzz target: the other targets, for example the shared library,
# are not meant to be built with a sanitizer.
san=none
case "${CFLAGS-}" in
*-fsanitize=address*) san=address ;;
*-fsanitize=memory*) san=memory ;;
*-fsanitize=undefined*) san=undefined ;;
esac

meson setup fuzzdir -Dfuzzing=libfuzzer "-Db_sanitize=$san"
meson compile -C fuzzdir fuzz
cp fuzzdir/fuzz "$OUT/"
