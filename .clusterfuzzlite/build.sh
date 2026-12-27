#!/bin/bash -eu
# Co-Developed: Vibe + GLM (Mistral AI)

# ClusterFuzzLite runs this inside the base builder image, with the
# sanitizer flags in $CFLAGS: meson setup picks them up from the
# environment. meson compiles the fuzz target with libFuzzer.
meson setup fuzzdir -Dfuzzing=libfuzzer
meson compile -C fuzzdir
cp fuzzdir/fuzz "$OUT/"
