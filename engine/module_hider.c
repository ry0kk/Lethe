#include <linux/module.h>
#include <linux/list.h>
#include <linux/kobject.h>

#include "module_hider.h"

static struct list_head *anchor_prev;
static bool hidden;

int module_hide(struct module *mod)
{
	if (!mod || hidden)
		return -EINVAL;

	anchor_prev = mod->list.prev;
	list_del(&mod->list);
	INIT_LIST_HEAD(&mod->list);
	hidden = true;
	return 0;
}

void module_unhide(struct module *mod)
{
	if (!hidden)
		return;

	if (anchor_prev && anchor_prev != &mod->list)
		list_add(&mod->list, anchor_prev);
	hidden = false;
}
