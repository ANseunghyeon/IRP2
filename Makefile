# Makefile

# Tools
CLANG ?= clang
GCC ?= gcc
BPFTOOL ?= bpftool

# Example: make PROG=my_program
PROG ?= mem_monitor

CFLAGS = -g -Wall
LDFLAGS = -lbpf -lpthread -lz
# libbpf headers expect one of __TARGET_ARCH_x86/__TARGET_ARCH_arm/... for BPF
# x86 here maps to x86_64 JIT as appropriate
BPF_CFLAGS = -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -I./vmlinux -I/usr/include -I/usr/include/x86_64-linux-gnu

BPF_OBJ = $(PROG).bpf.o
USER_APP = $(PROG)
SKELETON = $(PROG).skel.h
BPF_SRC = $(PROG).bpf.c
USER_SRC = $(PROG).c

all: $(USER_APP)


$(USER_APP): $(USER_SRC) $(SKELETON)
	$(GCC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(SKELETON): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

$(BPF_OBJ): $(BPF_SRC)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f $(USER_APP) $(BPF_OBJ) $(SKELETON)

.PHONY: all clean
