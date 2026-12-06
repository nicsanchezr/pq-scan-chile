VERSION ?= 1.1.0
LDFLAGS := -s -w
OUT := bin

all: $(OUT)/pqscan-linux-amd64 $(OUT)/pqscan-linux-arm64 $(OUT)/pqscan-darwin-amd64 $(OUT)/pqscan-darwin-arm64 $(OUT)/pqscan-windows-amd64.exe
	cd $(OUT) && sha256sum pqscan-* > SHA256SUMS

$(OUT)/pqscan-%:
	@mkdir -p $(OUT)
	GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$(basename $*))) CGO_ENABLED=0 \
	  go build -trimpath -ldflags "$(LDFLAGS)" -o $@ ./cmd/pqscan

test:
	go vet ./...

.PHONY: all test
