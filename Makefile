.PHONY: tidy test vet build run-server run-agent

tidy:
	go mod tidy

test:
	go test -race ./...

vet:
	go vet ./...

build:
	go build ./cmd/server
	go build ./cmd/agent

run-server:
	go run ./cmd/server

run-agent:
	go run ./cmd/agent
