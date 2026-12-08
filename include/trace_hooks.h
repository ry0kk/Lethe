#ifndef TRACE_HOOKS_H
#define TRACE_HOOKS_H

#include <linux/linkage.h>
#include <linux/ptrace.h>
#include <linux/sched.h>

asmlinkage long hooked_clone(const struct pt_regs *regs);
asmlinkage long hooked_clone3(const struct pt_regs *regs);
void hooked_wake_up_new_task(struct task_struct *p);
void hooked_account_process_tick(struct task_struct *p, int user_tick);

extern asmlinkage long (*orig_clone)(const struct pt_regs *regs);
extern asmlinkage long (*orig_clone3)(const struct pt_regs *regs);
extern void (*orig_wake_up_new_task)(struct task_struct *p);
extern void (*orig_account_process_tick)(struct task_struct *p, int user_tick);

#endif
