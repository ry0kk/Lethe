#ifndef MODULE_HIDER_H
#define MODULE_HIDER_H

#include <linux/module.h>

int module_hide(struct module *mod);
void module_unhide(struct module *mod);

#endif
