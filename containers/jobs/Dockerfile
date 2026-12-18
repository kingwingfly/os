# The job container (crates/jobs): a static binary in an otherwise empty image. Built from the
# repository root (cloudflare.config.ts's buildContext), so the workspace and its Cargo.lock
# are in the build; .dockerignore keeps secrets and build output out of it.
FROM docker.io/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p os-jobs \
    && cp target/release/os-jobs /jobs

FROM scratch
COPY --from=build /jobs /jobs
EXPOSE 8080
ENTRYPOINT ["/jobs"]
