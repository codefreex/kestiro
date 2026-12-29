# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# The Kestiro command-line tool as a container image. It holds the released
# program, the public certificate list and nothing else: no shell, no package
# manager. It runs as user 65532, never as root.
#
# The build context is made by `scripts/release all` (folder "docker"):
#   docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/codefreex/kestiro:0.2.0 docker
#
#   docker run --rm -v "$PWD:/work" ghcr.io/codefreex/kestiro scan /work
ARG CERTS_IMAGE=alpine:3.22
FROM --platform=$BUILDPLATFORM ${CERTS_IMAGE} AS certs
RUN apk add --no-cache ca-certificates && mkdir -p /out/home/kestiro /out/work /out/root/tmp && chmod 1777 /out/root/tmp

FROM scratch
ARG TARGETARCH
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY passwd group /etc/
COPY --from=certs --chown=65532:65532 /out/home/kestiro /home/kestiro
COPY --from=certs --chown=65532:65532 /out/work /work
# Copied through its parent, which keeps the mode of /tmp: everybody may write.
COPY --from=certs /out/root/ /
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /licenses/
COPY --chmod=0755 linux_${TARGETARCH}/kestiro-* /usr/bin/kestiro
ENV HOME=/home/kestiro PATH=/usr/bin KESTIRO_NO_UPDATE=1 SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/bin/kestiro"]
CMD ["--help"]
