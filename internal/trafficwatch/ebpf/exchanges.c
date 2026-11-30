/* Aggregate successful local stream writes. TCP learns both socket owners;
 * only the writer adds bytes. Addresses/cookies never leave the helper. */
#include <linux/bpf.h>
#define SEC(s) __attribute__((section(s), used))
#define CORE __attribute__((preserve_access_index))
#define INLINE static __attribute__((always_inline)) inline
#define MAP(name, key_t, val_t, kind, n) struct { int (*type)[kind]; int (*max_entries)[n]; key_t *key; val_t *value; } name SEC(".maps")
struct kernfs_node { __u64 id; } CORE;
struct cgroup { struct kernfs_node *kn; } CORE;
struct sock_cgroup_data { struct cgroup *cgroup; } CORE;
struct ns_common { unsigned int inum; } CORE;
struct net { struct ns_common ns; } CORE;
typedef struct { struct net *net; } possible_net_t;
struct addr { unsigned char ip[16]; };
struct sock_common { unsigned short skc_family, skc_num, skc_dport; __u32 skc_rcv_saddr, skc_daddr; struct addr skc_v6_rcv_saddr,skc_v6_daddr; possible_net_t skc_net; } CORE;
struct sock { struct sock_common __sk_common; struct sock_cgroup_data sk_cgrp_data; } CORE;
struct socket { struct sock *sk; } CORE;
struct unix_sock { struct sock *peer; } CORE;
struct settings { __u64 offset; __u32 netns,pad; };
struct endpoint { struct addr addr; __u16 port; __u16 pad; };
struct tcp_key { __u64 slice,group,cookie; struct endpoint local,remote; };
struct edge { __u64 slice,from,to,group; };
MAP(edge_config,__u32,struct settings,BPF_MAP_TYPE_ARRAY,1);
MAP(tcp_endpoints,struct tcp_key,__u64,BPF_MAP_TYPE_HASH,4096);
MAP(unix_bytes,struct edge,__u64,BPF_MAP_TYPE_HASH,4096);
struct lost {__u64 slot,n;};
MAP(edge_lost,__u32,struct lost,BPF_MAP_TYPE_PERCPU_ARRAY,32);
static long (*probe)(void *,__u32,const void *)=(void*)BPF_FUNC_probe_read_kernel;
static void *(*lookup)(void *,const void *)=(void*)BPF_FUNC_map_lookup_elem;
static long (*update)(void*,const void*,const void*,__u64)=(void*)BPF_FUNC_map_update_elem;
static __u64 (*clock_ns)(void)=(void*)BPF_FUNC_ktime_get_ns;
static long (*getret)(void*,__u64*)=(void*)BPF_FUNC_get_func_ret;
static __u64 (*cookie)(struct sock*)=(void*)BPF_FUNC_get_socket_cookie;
#define READ(out,field) probe(&(out),sizeof(out),&(field))
INLINE __u64 owner(struct sock *sk){
 struct cgroup *cg=0;struct kernfs_node *kn=0;__u64 id=0;
 if(!sk||READ(cg,sk->sk_cgrp_data.cgroup)||!cg||READ(kn,cg->kn)||!kn||READ(id,kn->id))return 0;
 return id;
}
INLINE int in_scope(struct sock *sk,struct settings *cfg){
 struct net *net=0;__u32 n=0;
 return sk && cfg && !READ(net,sk->__sk_common.skc_net.net) && net && !READ(n,net->ns.inum) && n==cfg->netns;
}
INLINE void count(void *map,void *key,__u64 n,__u64 slice){
 __u64 zero=0,*v=lookup(map,key); if(!v){update(map,key,&zero,BPF_NOEXIST);v=lookup(map,key);}
 if(v){if(n)__sync_fetch_and_add(v,n);}else{
 __u32 i=slice%32;struct lost *row=lookup(&edge_lost,&i);
 if(row){if(row->slot!=slice){row->slot=slice;row->n=0;}row->n++;}
 }
}
INLINE int local6(struct addr *a){
 __u8 *p=a->ip;
 if(p[0]|p[1]|p[2]|p[3]|p[4]|p[5]|p[6]|p[7]|p[8]|p[9])return 0;
 return ((!p[10]&&!p[11]&&!p[12]&&!p[13]&&!p[14]&&p[15]==1)||
 (p[10]==255&&p[11]==255&&p[12]==127));
}
INLINE int tcp(struct sock *sk,__u64 n){
 __u32 zero=0;struct settings *cfg=lookup(&edge_config,&zero);
 if(!in_scope(sk,cfg))return 0;
 struct tcp_key k={};__u16 family=0,port=0;
 if(READ(family,sk->__sk_common.skc_family))return 0;
 if(family==2){
 if(probe(k.local.addr.ip+12,4,&sk->__sk_common.skc_rcv_saddr)||probe(k.remote.addr.ip+12,4,&sk->__sk_common.skc_daddr))return 0;
 if(k.local.addr.ip[12]!=127||k.remote.addr.ip[12]!=127)return 0;
 k.local.addr.ip[10]=k.local.addr.ip[11]=255;k.remote.addr.ip[10]=k.remote.addr.ip[11]=255;
 }else if(family==10){
 if(READ(k.local.addr,sk->__sk_common.skc_v6_rcv_saddr)||READ(k.remote.addr,sk->__sk_common.skc_v6_daddr)||!local6(&k.local.addr)||!local6(&k.remote.addr))return 0;
 }else{return 0;}
 if(READ(k.local.port,sk->__sk_common.skc_num)||READ(port,sk->__sk_common.skc_dport))return 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
 port=__builtin_bswap16(port);
#endif
 k.remote.port=port;k.cookie=cookie(sk);k.group=owner(sk);
 if(!port||!k.local.port||!k.cookie||!k.group)return 0;
 k.slice=(clock_ns()+cfg->offset)/30000000000ULL;count(&tcp_endpoints,&k,n,k.slice);return 0;
}
/* Both sendmsg implementations return int. Upper bits of a tracing slot
 * cannot be used to determine whether the call returned a negative errno. */
INLINE __u32 written(void *ctx){
 __u64 raw=0;if(getret(ctx,&raw))return 0;
 __s32 n=(__s32)raw;return n>0?(__u32)n:0;
}
SEC("fexit/tcp_sendmsg")
int tcp_write(__u64 *ctx){__u32 n=written(ctx);return n?tcp((void*)ctx[0],n):0;}
SEC("fentry/tcp_rcv_established")
int tcp_peer(__u64 *ctx){return tcp((void*)ctx[0],0);}
static __u64 (*current_group)(void)=(void*)BPF_FUNC_get_current_cgroup_id;
static struct unix_sock *(*to_unix)(struct sock *)=(void*)BPF_FUNC_skc_to_unix_sock;
INLINE int unix_side(struct socket *socket,__u64 n){
 __u32 zero=0;struct settings *cfg=lookup(&edge_config,&zero);
 if(!socket)return 0;struct sock *sk=socket->sk;if(!in_scope(sk,cfg))return 0;
 struct unix_sock *us=to_unix(sk);if(!us)return 0;
 struct sock *peer=us->peer;if(!in_scope(peer,cfg))return 0;
 struct edge k={.from=cookie(sk),.to=cookie(peer),.group=current_group(),.slice=(clock_ns()+cfg->offset)/30000000000ULL};
 if(k.from&&k.to&&k.group)count(&unix_bytes,&k,n,k.slice);return 0;
}
SEC("fexit/unix_stream_sendmsg")
int unix_write(__u64 *ctx){__u32 n=written(ctx);return n?unix_side((void*)ctx[0],n):0;}
SEC("fentry/unix_stream_recvmsg")
int unix_reader(__u64 *ctx){return unix_side((void*)ctx[0],0);}
char exchange_license[] SEC("license")="GPL";
