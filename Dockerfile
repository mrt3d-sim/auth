FROM rust:1.100.1-alpine3.23 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Dependencies only, so a source change does not compile them again.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
  && cargo build --release --locked \
  && rm -r src
COPY build.rs ./
COPY migrations ./migrations
COPY public ./public
COPY templates ./templates
COPY src ./src
# The copied files can be older than the placeholder build; touch makes cargo see them as new.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

FROM alpine:3.23.3
RUN adduser -D -H -u 10001 auth
COPY --from=build /src/target/release/auth /auth
USER auth
EXPOSE 8083 9083
ENTRYPOINT ["/auth"]
