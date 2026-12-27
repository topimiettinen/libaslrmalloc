# Co-Developed: Vibe + GLM (Mistral AI)
# The image is only used by ClusterFuzzLite to compile the fuzz
# targets: it is never published or run as a service, and root is
# needed for apt-get. The build context is the public repository
# checkout, and .dockerignore excludes the repository metadata, the
# CI configuration and local build directories.
FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    meson ninja-build
COPY . $SRC/libaslrmalloc
WORKDIR $SRC/libaslrmalloc
COPY .clusterfuzzlite/build.sh $SRC/
