.PHONY: build-daemon cross-build test-go build-ui build-desktop

build-daemon:
	CGO_ENABLED=0 go build -o dist/mobiusd.exe ./cmd/mobiusd

cross-build:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o dist/mobiusd-windows-amd64.exe ./cmd/mobiusd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/mobiusd-linux-amd64 ./cmd/mobiusd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/mobiusd-linux-arm64 ./cmd/mobiusd
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/mobiusd-darwin-arm64 ./cmd/mobiusd

test-go:
	CGO_ENABLED=0 go test -v -count=1 ./internal/...

build-ui:
	cd ui && npm run typecheck && npm run test && npm run build

build-desktop:
	cd desktop && npm run typecheck && npm run build
