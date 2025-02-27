FROM rust:alpine3.21
RUN apk --no-cache add curl musl-dev cmake && curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s
WORKDIR /home/
COPY /src froosh/src
COPY Cargo.* froosh/
WORKDIR /home/froosh/
RUN cargo build --release
EXPOSE 3000
ENTRYPOINT [ "target/release/froosh", "run", "-p", "3000", "-g" ]