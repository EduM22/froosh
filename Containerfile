FROM rust:alpine3.21 AS builder
RUN apk --no-cache add curl musl-dev cmake && \
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
WORKDIR /home/froosh/
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

FROM alpine:3.21.3 AS runtime
RUN apk --no-cache add ca-certificates && \
    addgroup -S froosh && \
    adduser -S -G froosh -h /var/lib/froosh froosh && \
    mkdir -p /var/lib/froosh/sboms && \
    chown -R froosh:froosh /var/lib/froosh

COPY --from=builder /usr/local/bin/grype /usr/local/bin/grype
COPY --from=builder /home/froosh/target/release/froosh /usr/local/bin/froosh

USER froosh
WORKDIR /var/lib/froosh
VOLUME ["/var/lib/froosh"]
EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/froosh", "run", "-p", "3000", "-g", "--db-path", "/var/lib/froosh/froosh.db", "--save-location", "/var/lib/froosh/sboms"]
