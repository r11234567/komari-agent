/* Socket-owned traffic, scoped to the selected host interface. */
#include <linux/bpf.h>

#define SEC(s) __attribute__((section(s), used))
#define INLINE static __attribute__((always_inline)) inline
#define U(n, v) int (*n)[v]
#define T(n, v) v *n

struct bucket_key { __u64 stamp, cgroup; };
struct counts { __u64 rx, tx; };
struct limits { __u64 offset, netns_cookie; __u32 ifindex, generation; };
struct local_key { __u8 ip[16]; __u32 generation; };
struct {
    U(type, BPF_MAP_TYPE_ARRAY);
    U(max_entries, 1);
    T(key, __u32);
    T(value, struct limits);
} workload_config SEC(".maps");
struct {
    U(type, BPF_MAP_TYPE_HASH);
    U(max_entries, 4096);
    T(key, struct bucket_key);
    T(value, struct counts);
} workload_bytes SEC(".maps");
struct {
    U(type, BPF_MAP_TYPE_HASH);
    U(max_entries, 2048);
    T(key, struct local_key);
    T(value, __u8);
} workload_local SEC(".maps");
struct lost_row { __u64 stamp, packets; };
struct {
    U(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    U(max_entries, 32);
    T(key, __u32);
    T(value, struct lost_row);
} workload_lost SEC(".maps");

static void *(*lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*update)(void *, const void *, const void *, __u64) = (void *)BPF_FUNC_map_update_elem;
static long (*load)(void *, __u32, void *, __u32) = (void *)BPF_FUNC_skb_load_bytes;
static __u64 (*sock_cgroup)(void *) = (void *)BPF_FUNC_skb_cgroup_id;
static __u64 (*clock_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static __u64 (*netns_cookie)(void *) = (void *)BPF_FUNC_get_netns_cookie;

INLINE int loop6(const __u8 *p) {
    if (p[0] | p[1] | p[2] | p[3] | p[4] | p[5] | p[6] | p[7] | p[8] | p[9])
        return 0;
    return (p[10] == 255 && p[11] == 255 && p[12] == 127) ||
        (!(p[10] | p[11] | p[12] | p[13] | p[14]) && p[15] == 1);
}

#ifdef PROGRAM_DETAIL
#include "program_identity.h"
#endif

INLINE int count(struct __sk_buff *skb, int ingress, int cookie) {
    __u32 zero = 0;
    struct limits *cfg = lookup(&workload_config, &zero);
    if (!cfg || !cfg->ifindex || skb->ifindex != cfg->ifindex)
        return 1;
    if (cookie && netns_cookie(skb) != cfg->netns_cookie)
        return 1;
    struct local_key local = {.generation = cfg->generation};
    __u8 first;
    if (load(skb, 0, &first, sizeof(first)))
        return 1;
    if (first >> 4 == 4) {
        __u8 ip[20];
        if (load(skb, 0, ip, sizeof(ip)) || ip[12] == 127 || ip[16] == 127)
            return 1;
        if (!cookie) {
            local.ip[10] = local.ip[11] = 255;
            if (ingress)
                __builtin_memcpy(local.ip + 12, ip + 16, 4);
            else
                __builtin_memcpy(local.ip + 12, ip + 12, 4);
        }
    } else if (first >> 4 == 6) {
        __u8 ip[40];
        if (load(skb, 0, ip, sizeof(ip)) || loop6(ip + 8) || loop6(ip + 24))
            return 1;
        if (!cookie) {
            if (ingress)
                __builtin_memcpy(local.ip, ip + 24, 16);
            else
                __builtin_memcpy(local.ip, ip + 8, 16);
        }
    } else {
        return 1;
    }
    if (!cookie && !lookup(&workload_local, &local))
        return 1;
    __u64 id = sock_cgroup(skb);
    if (!id)
        return 1;
    struct bucket_key key = { .stamp = (clock_ns() + cfg->offset) / 30000000000ULL, .cgroup = id };
#ifdef PROGRAM_DETAIL
    return record_program(skb, &key, ingress);
#else
    struct counts *n = lookup(&workload_bytes, &key);
    if (!n) {
        struct counts empty = {};
        update(&workload_bytes, &key, &empty, BPF_NOEXIST);
        n = lookup(&workload_bytes, &key);
    }
    if (!n) {
        __u32 slot = key.stamp % 32;
        struct lost_row *lost = lookup(&workload_lost, &slot);
        if (lost) {
            if (lost->stamp != key.stamp) {
                lost->stamp = key.stamp;
                lost->packets = 0;
            }
            lost->packets++;
        }
    }
    if (n) {
        if (ingress)
            __sync_fetch_and_add(&n->rx, skb->len);
        else
            __sync_fetch_and_add(&n->tx, skb->len);
    }
    return 1;
#endif
}

SEC("cgroup_skb/ingress")
int workload_in(struct __sk_buff *skb) { return count(skb, 1, 1); }
SEC("cgroup_skb/egress")
int workload_out(struct __sk_buff *skb) { return count(skb, 0, 1); }
SEC("cgroup_skb/ingress")
int workload_compat_in(struct __sk_buff *skb) { return count(skb, 1, 0); }
SEC("cgroup_skb/egress")
int workload_compat_out(struct __sk_buff *skb) { return count(skb, 0, 0); }
char workload_license[] SEC("license") = "Dual MIT/GPL";
