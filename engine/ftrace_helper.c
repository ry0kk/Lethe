#include <linux/module.h>
#include <linux/ftrace.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/kprobes.h>

#include "ftrace_helper.h"

unsigned long resolve_sym(const char *name)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
	struct kprobe kp = { .symbol_name = name };
	unsigned long addr;

	if (register_kprobe(&kp) < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
#else
	return kallsyms_lookup_name(name);
#endif
}

static void (*fn_set_memory_rw)(unsigned long, int);
static void (*fn_set_memory_ro)(unsigned long, int);

static void mem_resolve(void)
{
	if (!fn_set_memory_rw) {
		fn_set_memory_rw = (void *)resolve_sym("set_memory_rw");
		fn_set_memory_ro = (void *)resolve_sym("set_memory_ro");
	}
}

bool mem_available(void)
{
	mem_resolve();
	return fn_set_memory_rw && fn_set_memory_ro;
}

bool mem_rw(unsigned long addr)
{
	mem_resolve();
	if (!fn_set_memory_rw)
		return false;
	fn_set_memory_rw(addr & PAGE_MASK, 1);
	return true;
}

void mem_ro(unsigned long addr)
{
	if (fn_set_memory_ro)
		fn_set_memory_ro(addr & PAGE_MASK, 1);
}

#define ENGINE_MAX_SLOTS 64

static struct hook_slot *dispatch_tbl[ENGINE_MAX_SLOTS];
static int dispatch_n;
static bool engine_live;
static struct ftrace_ops engine_ops;

static void setup_orig(struct hook_slot *slot)
{
	const unsigned char *p = (const unsigned char *)slot->addr;
	unsigned long base = slot->addr;

	if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA)
		base += 4;
	base += 5;

	*(slot->orig) = (void *)base;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
static void notrace engine_thunk(unsigned long ip,
	unsigned long parent_ip,
	struct ftrace_ops *ops,
	struct ftrace_regs *fregs)
{
	struct pt_regs *regs = ftrace_get_regs(fregs);
	int i;

	if (!regs)
		return;
	for (i = 0; i < dispatch_n; i++) {
		if (dispatch_tbl[i]->addr == ip) {
			regs->ip = (unsigned long)dispatch_tbl[i]->fn;
			return;
		}
	}
}
#else
static void notrace engine_thunk(unsigned long ip,
	unsigned long parent_ip,
	struct ftrace_ops *ops,
	struct pt_regs *regs)
{
	int i;

	for (i = 0; i < dispatch_n; i++) {
		if (dispatch_tbl[i]->addr == ip) {
			regs->ip = (unsigned long)dispatch_tbl[i]->fn;
			return;
		}
	}
}
#endif

int hook_engine_add(struct hook_slot *slot)
{
	int err;

	if (dispatch_n >= ENGINE_MAX_SLOTS)
		return -ENOMEM;
	slot->addr = resolve_sym(slot->sym);
	if (!slot->addr)
		return -ENOENT;
	setup_orig(slot);
	dispatch_tbl[dispatch_n] = slot;
	smp_wmb();
	dispatch_n++;

	err = ftrace_set_filter_ip(&engine_ops, slot->addr, 0, 0);
	if (err) {
		dispatch_n--;
		dispatch_tbl[dispatch_n] = NULL;
		return err;
	}
	return 0;
}

int hook_engine_init(struct hook_slot *slots, int n)
{
	int i, err;

	dispatch_n = 0;
	engine_live = false;

	engine_ops.func = engine_thunk;
	engine_ops.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY;
#ifndef PTREGS_SYSCALL_STUBS
	engine_ops.flags &= ~FTRACE_OPS_FL_SAVE_REGS;
#endif

	for (i = 0; i < n; i++) {
		err = hook_engine_add(&slots[i]);
		if (err) {
			while (--i >= 0)
				ftrace_set_filter_ip(&engine_ops,
					dispatch_tbl[i]->addr, 1, 0);
			dispatch_n = 0;
			return err;
		}
	}
	err = register_ftrace_function(&engine_ops);
	if (err) {
		for (i = 0; i < dispatch_n; i++)
			ftrace_set_filter_ip(&engine_ops,
				dispatch_tbl[i]->addr, 1, 0);
		dispatch_n = 0;
		return err;
	}
	engine_live = true;
	return 0;
}

void hook_engine_exit(void)
{
	int i;
	if (!engine_live)
		return;

	unregister_ftrace_function(&engine_ops);

	for (i = 0; i < dispatch_n; i++)
		ftrace_set_filter_ip(&engine_ops, dispatch_tbl[i]->addr, 1, 0);
	dispatch_n = 0;
	engine_live = false;
}

void hook_engine_pause(void)
{
	if (engine_live) {
		unregister_ftrace_function(&engine_ops);
		engine_live = false;
	}
}

int hook_engine_resume(void)
{
	int err;

	if (engine_live)
		return 0;
	err = register_ftrace_function(&engine_ops);
	if (!err)
		engine_live = true;
	return err;
}
