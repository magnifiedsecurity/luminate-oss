# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

FROM golang:1.26@sha256:3aff6657219a4d9c14e27fb1d8976c49c29fddb70ba835014f477e1c70636647 AS build
WORKDIR /src

ARG LUMINATE_VERSION=dev
ARG LUMINATE_COMMIT=unknown

COPY go.mod ./
COPY main.go ./
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build \
    -buildvcs=false \
    -trimpath \
    -ldflags "-s -w -X main.version=${LUMINATE_VERSION} -X main.commit=${LUMINATE_COMMIT}" \
    -o /out/luminate .
RUN mkdir -p /out/store

FROM gcr.io/distroless/static-debian12:nonroot@sha256:f5b485ea962d9bd1186b2f6b3a061191539b905b82ec395de78cbfae51f20e35

LABEL org.opencontainers.image.title="Luminate OSS" \
      org.opencontainers.image.description="Inline security gateway for LLM API traffic" \
      org.opencontainers.image.vendor="Magnified Security" \
      org.opencontainers.image.licenses="GPL-3.0-only"

COPY --from=build --chown=nonroot:nonroot /out/store /data/luminate
COPY --from=build /out/luminate /luminate

WORKDIR /data/luminate
VOLUME ["/data/luminate"]
USER nonroot:nonroot

ENV LUMINATE_TRANSPORT=proxy \
    LUMINATE_DB=/data/luminate \
    LUMINATE_ADDR=0.0.0.0:7080

EXPOSE 7080 9090
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/luminate", "-healthcheck"]

ENTRYPOINT ["/luminate"]
