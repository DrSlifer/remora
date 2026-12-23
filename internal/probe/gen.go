// Package probe loads remora's eBPF programs, attaches them to Docker's
// cgroup folder, and reads their events.
package probe

// The generated files (remora_bpfel.go, remora_bpfel.o) are committed, so
// building remora needs no clang. Regenerate after editing remora.bpf.c with
// `go generate ./internal/probe` (needs clang, libbpf headers and Linux UAPI
// headers).
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -mcpu=v3" -target bpfel -type conn_ev -type data_ev -type budget remora remora.bpf.c
