/* Capture cgroup v2 directory creation paths synchronously in-kernel. */
#include <linux/bpf.h>

#define SEC(s) __attribute__((section(s), used))
#define U(n, v) int (*n)[v]
#define T(n, v) v *n

struct cgroup_mkdir_ctx {
    __u64 pad;
    __s32 root;
    __s32 level;
    __u64 id;
    __u32 path_loc;
};

struct cgroup_path_val {
    char path[256];
};

struct {
    U(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    U(max_entries, 1);
    T(key, __u32);
    T(value, struct cgroup_path_val);
} cgroup_path_scratch SEC(".maps");

struct {
    U(type, BPF_MAP_TYPE_LRU_HASH);
    U(max_entries, 4096);
    T(key, __u64);
    T(value, struct cgroup_path_val);
} cgroup_paths SEC(".maps");

static void *(*lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*update)(void *, const void *, const void *, __u64) = (void *)BPF_FUNC_map_update_elem;
static long (*probe_str)(void *, __u32, const void *) = (void *)BPF_FUNC_probe_read_kernel_str;

SEC("tracepoint/cgroup/cgroup_mkdir")
int trace_cgroup_mkdir(struct cgroup_mkdir_ctx *ctx) {
    if (ctx->root != 0)
        return 0;
    __u64 id = ctx->id;
    if (!id)
        return 0;
    __u32 off = ctx->path_loc & 0xffff;
    if (off < sizeof(*ctx) || off >= 4096)
        return 0;
    __u32 zero = 0;
    struct cgroup_path_val *buf = lookup(&cgroup_path_scratch, &zero);
    if (!buf)
        return 0;
    buf->path[0] = 0;
    long n = probe_str(buf->path, sizeof(buf->path), (const char *)ctx + off);
    if (n <= 0 || buf->path[0] == 0)
        return 0;
    update(&cgroup_paths, &id, buf, BPF_ANY);
    return 0;
}

char cgroup_mkdir_license[] SEC("license") = "GPL";
