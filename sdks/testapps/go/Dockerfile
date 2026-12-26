# The same shop with Go's own web server.
FROM golang:1 AS build
WORKDIR /app
COPY go /sdk
COPY testapps/go/ ./
RUN go mod tidy && CGO_ENABLED=0 go build -o /shop .
FROM alpine:3.22
COPY --from=build /shop /shop
CMD ["/shop"]
