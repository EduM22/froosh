FROM rust:alpine3.21 AS builder
RUN apk --no-cache add curl musl-dev cmake && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s
WORKDIR /home/froosh/
COPY Cargo.* ./
COPY /src ./src
RUN cargo fetch && cargo build --release
FROM alpine:3.21 AS runtime
COPY --from=builder /bin/grype /bin/grype
COPY --from=builder /home/froosh/target/release/froosh /usr/local/bin/froosh
EXPOSE 3000
ENTRYPOINT [ "/usr/local/bin/froosh", "run", "-p", "3000", "-g" ]