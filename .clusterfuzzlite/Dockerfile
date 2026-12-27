# Co-Developed: Vibe + GLM (Mistral AI)
FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    meson ninja-build
COPY . $SRC/libaslrmalloc
WORKDIR $SRC/libaslrmalloc
COPY .clusterfuzzlite/build.sh $SRC/
