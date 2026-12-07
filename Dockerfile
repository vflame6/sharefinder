# One Dockerfile, two ways to get the binary:
#   docker build .            compiles it from source (the default target)
#   GoReleaser (dockers_v2)   builds --target=release, which copies the binary
#                             GoReleaser already built for the target platform
# Both need BuildKit, the default builder: it builds only the stages the
# target uses, and sends it only the paths the COPY lines name, so nothing
# else in the directory (.git, scan results, dist) enters the build.

FROM golang:1.27-alpine AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY cmd/ cmd/
COPY logger/ logger/
COPY scanner/ scanner/
COPY utils/ utils/
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o sharefinder .

# what both images run on
FROM alpine:latest AS runtime
RUN apk upgrade --no-cache
RUN adduser -D -u 1000 -s /sbin/nologin app
ENTRYPOINT ["sharefinder"]

# the published image: GoReleaser's build context holds the binaries it built
FROM runtime AS release
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/sharefinder /usr/local/bin/sharefinder
USER app

# the default target: the binary built from source above
FROM runtime
COPY --from=build /app/sharefinder /usr/local/bin/sharefinder
USER app
