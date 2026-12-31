# Co-Developed: Vibe + GLM (Mistral AI)
# The image is only used by ClusterFuzzLite to compile the fuzz
# targets: it is never published or run as a service, and root is
# needed for apt-get. The build context is the public repository
# checkout, and .dockerignore excludes the repository metadata, the
# CI configuration and local build directories.
# The base image is pinned to a digest for reproducible builds;
# Dependabot updates the digest when the image is rebuilt. The
# amd64 platform is selected for the amd64-only runners, so that
# rebuilds of the arm64 child image don't open pull requests.
FROM --platform=linux/amd64 gcr.io/oss-fuzz-base/base-builder:latest@sha256:1adb339640ec21628528c1c83cb714059762cc8e678415aa6b0e8f2129b66501
RUN apt-get update && apt-get install -y --no-install-recommends \
    meson ninja-build
COPY . $SRC/libaslrmalloc
WORKDIR $SRC/libaslrmalloc
COPY .clusterfuzzlite/build.sh $SRC/
