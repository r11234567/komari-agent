/* Optional diagnostic: explicit Netfilter drops on a local ingress device. */
#include <linux/bpf.h>

#define SEC(s) __attribute__((section(s), used))
#define U(n, v) int (*n)[v]
#define T(n, v) v *n
#define CORE __attribute__((preserve_access_index))

struct ns_common { unsigned int inum; } CORE;
struct net { struct ns_common ns; } CORE;
typedef struct { struct net *net; } possible_net_t;
struct net_device { int ifindex; possible_net_t nd_net; } CORE;
struct sk_buff { struct net_device *dev; unsigned int len; int skb_iif; } CORE;
enum skb_drop_reason { SKB_DROP_REASON_NETFILTER_DROP = 0 };

struct limits { __u64 offset; __u32 ifindex, netns; };
struct row { __u64 bucket, bytes; };
struct {
    U(type, BPF_MAP_TYPE_ARRAY);
    U(max_entries, 1);
    T(key, __u32);
    T(value, struct limits);
} drop_config SEC(".maps");
struct {
    U(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    U(max_entries, 32);
    T(key, __u32);
    T(value, struct row);
} dropped_bytes SEC(".maps");

static void *(*lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
static long (*probe)(void *, __u32, const void *) = (void *)BPF_FUNC_probe_read_kernel;
static __u64 (*clock_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;

static __attribute__((always_inline)) inline int count_drop(struct sk_buff *skb, __u32 reason) {
    int code = __builtin_preserve_enum_value(*(enum skb_drop_reason *)SKB_DROP_REASON_NETFILTER_DROP, 1);
    if (reason != (__u32)code)
        return 0;
    __u32 zero = 0;
    struct limits *cfg = lookup(&drop_config, &zero);
    if (!cfg)
        return 0;
    struct net_device *dev = 0;
    int ingress = 0, index = 0;
    __u32 length = 0, inum = 0;
    struct net *net = 0;
    if (probe(&ingress, sizeof(ingress), &skb->skb_iif) || ingress != cfg->ifindex ||
        probe(&dev, sizeof(dev), &skb->dev) || !dev ||
        probe(&index, sizeof(index), &dev->ifindex) || index != ingress ||
        probe(&net, sizeof(net), &dev->nd_net.net) || !net ||
        probe(&inum, sizeof(inum), &net->ns.inum) || inum != cfg->netns ||
        probe(&length, sizeof(length), &skb->len))
        return 0;
    __u64 bucket = (clock_ns() + cfg->offset) / 30000000000ULL;
    __u32 slot = bucket % 32;
    struct row *r = lookup(&dropped_bytes, &slot);
    if (r) {
        if (r->bucket != bucket) {
            r->bucket = bucket;
            r->bytes = 0;
        }
        r->bytes += length;
    }
    return 0;
}
SEC("tp_btf/kfree_skb")
int firewall_drop(__u64 *ctx) {
    return count_drop((struct sk_buff *)ctx[0], (__u32)ctx[2]);
}
SEC("raw_tp/kfree_skb")
int firewall_drop_raw(__u64 *ctx) {
    return count_drop((struct sk_buff *)ctx[0], (__u32)ctx[2]);
}
char drop_license[] SEC("license") = "GPL";
