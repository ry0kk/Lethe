obj-m += lethe.o
lethe-y := main.o \
           engine/ftrace_helper.o \
           engine/hook_window.o \
           engine/module_hider.o \
           engine/dmesg_filter.o \
           engine/lkrg_bypass.o \
           hooks/filters.o \
           hooks/fs_hooks.o \
           hooks/kill_hooks.o \
           hooks/protect_hooks.o \
           hooks/read_hooks.o \
           hooks/recvmsg_hooks.o \
           hooks/net_hooks.o \
           hooks/trace_hooks.o \
           hooks/bpf_hooks.o \
           hooks/bpf_shim.o \
           hooks/magic_packet.o

ccflags-y += -I$(src)/include

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
	$(MAKE) KBUILD_MODPOST_WARN=1 -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
