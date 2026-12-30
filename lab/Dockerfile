# CVE-2026-152654 lab: mock SonicWall SMA1000 management console REST API.
# MODE=vuln emulates 12.4.3-03670; MODE=patched emulates 12.4.3-04052.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -o /nullconsole-lab main.go

FROM alpine:3.20
COPY --from=build /nullconsole-lab /nullconsole-lab
ENV MODE=vuln LISTEN=:8443
EXPOSE 8443
ENTRYPOINT ["/nullconsole-lab"]
