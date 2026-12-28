FROM rust:1.100.1-alpine3.23 AS chef
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /src

FROM chef AS plan
COPY . .
RUN cargo chef prepare

FROM chef AS build
# The recipe changes only with the dependencies, so a source change does not compile them again.
COPY --from=plan /src/recipe.json ./
RUN cargo chef cook --release --locked
COPY . .
# Without `target`, the cache in CI keeps only the layer with the dependencies.
RUN cargo build --release --locked && mv target/release/auth /auth && rm -r target

FROM alpine:3.23.3
# Fails on purpose: a trial of the rule on main.
RUN false
# The folder is for a signing key that the service makes when none is set. It is in no volume on purpose.
RUN adduser -D -H -u 10001 auth && install -d -o auth -m 700 /var/lib/auth
ENV AUTH_KEY_FILE=/var/lib/auth/signing-key
COPY --from=build /auth /auth
USER auth
EXPOSE 8083 9083
ENTRYPOINT ["/auth"]
