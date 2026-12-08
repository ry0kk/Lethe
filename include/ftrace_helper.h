#ifndef FTRACE_HELPER_H
#define FTRACE_HELPER_H

#include <linux/ftrace.h>
#include <linux/linkage.h>
#include <linux/version.h>

#if defined(CONFIG_X86_64) && (LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0))
#define PTREGS_SYSCALL_STUBS 1
#endif

struct hook_slot {
	const char *sym;
	void *fn;
	void **orig;
	unsigned long addr;
};

#define HOOK(_sym, _fn, _orig) \
	{ .sym = (_sym), .fn = (void *)(_fn), .orig = (void **)(_orig) }

unsigned long resolve_sym(const char *name);
bool mem_available(void);
bool mem_rw(unsigned long addr);
void mem_ro(unsigned long addr);

int hook_engine_init(struct hook_slot *slots, int n);
void hook_engine_exit(void);
int hook_engine_add(struct hook_slot *slot);
void hook_engine_pause(void);
int hook_engine_resume(void);

#endif
