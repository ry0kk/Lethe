#ifndef BPF_SHIM_H
#define BPF_SHIM_H

#include <linux/types.h>
#include <linux/sched.h>

extern u64 (*orig_bpf_get_current_pid_tgid)(void);
extern u64 (*orig_bpf_get_current_comm)(u64, u64, u64, u64, u64);

u64 hooked_bpf_get_current_pid_tgid(void);
u64 hooked_bpf_get_current_comm(u64, u64, u64, u64, u64);

int  bpf_shim_kretprobe_init(void);
void bpf_shim_kretprobe_exit(void);

#endif
