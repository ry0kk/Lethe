#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/random.h>

#include "hook_window.h"
#include "ftrace_helper.h"

static struct delayed_work dw;
static bool w_running;
static bool w_active;

static u64 cfg_active_min, cfg_active_max;
static u64 cfg_sleep_min, cfg_sleep_max;

static u64 rand_range(u64 lo, u64 hi)
{
	u64 r;

	if (hi <= lo)
		return lo;
	get_random_bytes(&r, sizeof(r));
	return lo + r % (hi - lo + 1);
}

static void window_fn(struct work_struct *work)
{
	int err;

	if (!w_running)
		return;
	if (!w_active) {
		err = hook_engine_resume();
		if (err) {
			w_running = false;
			return;
		}
		w_active = true;
		schedule_delayed_work(&dw,
			usecs_to_jiffies(rand_range(cfg_active_min,
				cfg_active_max)));
	} else {
		hook_engine_pause();
		w_active = false;
		schedule_delayed_work(&dw,
			usecs_to_jiffies(rand_range(cfg_sleep_min,
				cfg_sleep_max)));
	}
}

int window_start(u64 active_min_us, u64 active_max_us,
	u64 sleep_min_us, u64 sleep_max_us)
{
	if (w_running)
		return -EBUSY;
	cfg_active_min = active_min_us;
	cfg_active_max = active_max_us;
	cfg_sleep_min = sleep_min_us;
	cfg_sleep_max = sleep_max_us;
	w_running = true;
	w_active = false;

	INIT_DELAYED_WORK(&dw, window_fn);
	schedule_delayed_work(&dw,
		usecs_to_jiffies(rand_range(sleep_min_us, sleep_max_us)));
	return 0;
}

void window_stop(void)
{
	w_running = false;
	cancel_delayed_work_sync(&dw);

	if (w_active) {
		hook_engine_pause();
		w_active = false;
	}
}
