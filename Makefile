BINARY  := mdnsproxy
GOFLAGS := -trimpath -ldflags="-s -w"

.PHONY: all build gen test vet fmt image clean

all: build

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(BINARY) ./cmd/mdnsproxy
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/mdnsgen ./cmd/mdnsgen

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

image:
	TAG=v0.1.0 docker buildx bake

clean:
	rm -rf bin
