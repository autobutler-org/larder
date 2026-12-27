# The binaries come from `make build/linux`, so nothing runs here and one
# machine builds the image for both architectures.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/autobutler-org/larder" \
      org.opencontainers.image.description="A small artifact registry" \
      org.opencontainers.image.licenses="MIT-0"
COPY build/larder-linux-${TARGETARCH} /usr/local/bin/larder
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/larder"]
