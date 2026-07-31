.PHONY: build test run-server run-client docker-up docker-down clean

build:
	go build -o bin/server ./cmd/server/
	go build -o bin/client ./cmd/client/

test:
	go test -v ./...

run-server:
	go run ./cmd/server/

run-client:
	go run ./cmd/client/ -f data/sample_banners.json

docker-up:
	docker compose up -d --build

docker-client:
	docker compose run --rm client -f /data/sample_banners.json

docker-down:
	docker compose down -v

clean:
	rm -rf bin/
