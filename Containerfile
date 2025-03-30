FROM rust:alpine3.21 AS builder
RUN apk --no-cache add curl musl-dev cmake && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s
WORKDIR /home/froosh/
COPY Cargo.* ./
COPY /src ./src
RUN cargo fetch && cargo build --release

FROM node:23.10-slim AS node
WORKDIR /src
COPY /dash .
RUN npm install && npm run build

FROM alpine:3.21.3 AS runtime
COPY --from=builder /bin/grype /bin/grype
COPY --from=builder /home/froosh/target/release/froosh /usr/local/bin/froosh
COPY --from=node /src/dist /usr/local/froosh/dash
EXPOSE 3000
ENTRYPOINT [ "/usr/local/bin/froosh", "run", "-p", "3000", "-g" ]