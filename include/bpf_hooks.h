#ifndef BPF_HOOKS_H
#define BPF_HOOKS_H

struct bpf_map;

extern void *(*orig_bpf_ringbuf_reserve)(struct bpf_map *map, u64 size, u64 flags);
extern int (*orig_bpf_ringbuf_output)(struct bpf_map *map, void *data, u64 size, u64 flags);
extern void *(*orig_bpf_map_lookup_elem)(struct bpf_map *map, void *key);
extern int (*orig_bpf_map_update_elem)(struct bpf_map *map, void *key, void *value, u64 flags);
extern u64 (*orig_bpf_perf_event_output)(u64, u64, u64, u64, u64);

void *hooked_bpf_ringbuf_reserve(struct bpf_map *map, u64 size, u64 flags);
int hooked_bpf_ringbuf_output(struct bpf_map *map, void *data, u64 size, u64 flags);
void *hooked_bpf_map_lookup_elem(struct bpf_map *map, void *key);
int hooked_bpf_map_update_elem(struct bpf_map *map, void *key, void *value, u64 flags);
u64 hooked_bpf_perf_event_output(u64, u64, u64, u64, u64);

#endif
