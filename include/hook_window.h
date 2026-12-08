#ifndef HOOK_WINDOW_H
#define HOOK_WINDOW_H

#include <linux/types.h>

int window_start(u64 active_min_us, u64 active_max_us,
	u64 sleep_min_us, u64 sleep_max_us);
void window_stop(void);

#endif
