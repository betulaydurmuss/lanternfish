FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/lanternfish ./cmd/lanternfish

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lanternfish /usr/local/bin/lanternfish
USER nonroot:nonroot
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/lanternfish"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8765", "-listen-any"]
