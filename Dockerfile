FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go view.html index.html ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /server . && mkdir /data

FROM scratch
COPY --from=build /server /server
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
ENV GOMEMLIMIT=110MiB LISTEN_ADDR=:8080 DATABASE_PATH=/data/artifacts.db
EXPOSE 8080
ENTRYPOINT ["/server"]
