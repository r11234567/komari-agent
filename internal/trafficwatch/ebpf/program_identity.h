struct creator { char comm[16]; __u32 pid, pad; __u64 observed_boot_ns; };
struct {
    U(type, BPF_MAP_TYPE_SK_STORAGE);
    U(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
    T(key, int);
    T(value, struct creator);
} creators SEC(".maps");
struct prog_key { struct bucket_key bucket; struct creator creator; };
struct {
    U(type, BPF_MAP_TYPE_HASH);
    U(max_entries, 4096);
    T(key, struct prog_key);
    T(value, struct counts);
} program_bytes SEC(".maps");
struct {
    U(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    U(max_entries, 32);
    T(key, __u32);
    T(value, struct lost_row);
} program_lost SEC(".maps");
static void *(*storage)(void *, void *, void *, __u64) = (void *)BPF_FUNC_sk_storage_get;
static __u64 (*boot_time_ns)(void) = (void *)BPF_FUNC_ktime_get_boot_ns;
static long (*comm)(void *, __u32) = (void *)BPF_FUNC_get_current_comm;
static __u64 (*pid_tgid)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static struct bpf_sock *(*fullsk)(void *) = (void *)BPF_FUNC_sk_fullsock;
SEC("cgroup/sock_create")
int remember_creator(struct bpf_sock *sk) {
    struct creator *id = storage(&creators, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (id) {
        comm(id->comm, sizeof(id->comm));
        if (id->comm[0]=='h' && id->comm[1]=='t' && id->comm[2]=='t' && id->comm[3]=='p' &&
            (!id->comm[4] || (id->comm[4]=='s' && !id->comm[5]))) {
            id->pid = pid_tgid() >> 32;
            id->observed_boot_ns = boot_time_ns();
        }
    }
    return 1;
}
INLINE int record_program(struct __sk_buff *skb, struct bucket_key *bucket, int ingress) {
    struct prog_key key = {.bucket = *bucket};
    struct bpf_sock *sk = skb->sk;
    if (sk) {
        sk = fullsk(sk);
        if (sk) {
            struct creator *id = storage(&creators, sk, 0, 0);
            if (id) key.creator = *id;
        }
    }
    struct counts *row = lookup(&program_bytes, &key);
    if (!row) {
        struct counts empty = {};
        update(&program_bytes, &key, &empty, BPF_NOEXIST);
        row = lookup(&program_bytes, &key);
    }
    if (row) {
        if (ingress) __sync_fetch_and_add(&row->rx, skb->len);
        else __sync_fetch_and_add(&row->tx, skb->len);
    } else {
        __u32 slot = bucket->stamp % 32;
        struct lost_row *lost = lookup(&program_lost, &slot);
        if (lost) {
            if (lost->stamp != bucket->stamp) {
                lost->stamp = bucket->stamp;
                lost->packets = 0;
            }
            lost->packets++;
        }
    }
    return 1;
}
