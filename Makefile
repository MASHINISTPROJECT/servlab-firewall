# ServLab Firewall build targets
GO ?= go
CLANG ?= clang
OUT_DIR ?= build
BIN := $(OUT_DIR)/firewall
BPF_OBJ := $(OUT_DIR)/firewall_xdp.o
CONFIG ?= config.yaml

HOST_ARCH := $(shell uname -m)
BPF_ARCH ?= $(shell if [ "$(HOST_ARCH)" = "x86_64" ] || [ "$(HOST_ARCH)" = "amd64" ]; then echo x86; elif [ "$(HOST_ARCH)" = "aarch64" ] || [ "$(HOST_ARCH)" = "arm64" ]; then echo arm64; else echo "Unsupported BPF host architecture: $(HOST_ARCH)" >&2; exit 1; fi)
KERNEL_INCLUDE ?= /usr/include/$(HOST_ARCH)-linux-gnu
BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -I$(KERNEL_INCLUDE)

.PHONY: all bpf build test fmt vet run clean help

all: build

bpf: $(BPF_OBJ)

$(BPF_OBJ): bpf/firewall_xdp.c
	@mkdir -p $(OUT_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

build: $(BPF_OBJ)
	$(GO) build -o $(BIN) ./cmd/firewall

test:
	$(GO) test ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

run: build
	./$(BIN) --config $(CONFIG) serve

clean:
	rm -rf $(OUT_DIR)

help:
	@echo "Targets: all (default), bpf, build, test, fmt, vet, run, clean"
	@echo "Variables: GO, CLANG, OUT_DIR, CONFIG, BPF_ARCH, KERNEL_INCLUDE, BPF_CFLAGS"
