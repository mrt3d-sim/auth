FROM rust:1.100.1-alpine3.23 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
COPY src/proto ./src/proto
# Dependencies only, so a source change does not compile them again.
RUN echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
  && cargo build --release --locked \
  && rm -r src
COPY migrations ./migrations
COPY public ./public
COPY templates ./templates
COPY src ./src
# The copied files can be older than the placeholder build; touch makes cargo see them as new.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

FROM alpine:3.23.3
# The folder is for a signing key that the service makes when none is set. It is in no volume on purpose.
RUN adduser -D -H -u 10001 auth && install -d -o auth -m 700 /var/lib/auth
ENV AUTH_KEY_FILE=/var/lib/auth/signing-key
COPY --from=build /src/target/release/auth /auth
USER auth
EXPOSE 8083 9083
ENTRYPOINT ["/auth"]
