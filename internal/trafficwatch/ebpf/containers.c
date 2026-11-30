/* Container socket bytes and pre-SNAT host forwarding witnesses. No setns. */
#include <linux/bpf.h>
#define SEC(s) __attribute__((section(s),used))
#define CORE __attribute__((preserve_access_index))
#define INLINE static __attribute__((always_inline)) inline
#define MAP(n,kt,vt,kind,cap) struct {int (*type)[kind];int (*max_entries)[cap];kt *key;vt *value;} n SEC(".maps")
struct settings {__u64 offset;__u32 netns,pad;};
struct flow {__u8 src[16],dst[16];__u16 sport,dport;__u8 proto,pad[3];};
struct row {__u64 slice,group;struct flow tuple;__u32 ingress,idx; __u64 cookie;};
struct witness {__u64 slice;struct flow tuple;__u32 in,out;};
struct lost {__u64 slice,count;};
MAP(path_config,__u32,struct settings,BPF_MAP_TYPE_ARRAY,1);
MAP(container_ids,__u64,__u8,BPF_MAP_TYPE_HASH,4096);
MAP(host_bridges,__u32,__u8,BPF_MAP_TYPE_HASH,256);
MAP(path_sockets,struct row,__u64,BPF_MAP_TYPE_HASH,4096);
MAP(path_witness,struct witness,__u8,BPF_MAP_TYPE_HASH,4096);
MAP(path_loss,__u32,struct lost,BPF_MAP_TYPE_PERCPU_ARRAY,32);
static void *(*get)(void*,const void*)=(void*)BPF_FUNC_map_lookup_elem;
static long (*put)(void*,const void*,const void*,__u64)=(void*)BPF_FUNC_map_update_elem;
static long (*load)(void*,__u32,void*,__u32)=(void*)BPF_FUNC_skb_load_bytes;
static long (*probe)(void*,__u32,const void*)=(void*)BPF_FUNC_probe_read_kernel;
static __u64 (*ktime)(void)=(void*)BPF_FUNC_ktime_get_ns;
static __u64 (*groupid)(void*)=(void*)BPF_FUNC_skb_cgroup_id;
INLINE void loss(__u64 s){__u32 i=s%32;struct lost *l=get(&path_loss,&i);if(l){if(l->slice!=s){l->slice=s;l->count=0;}l->count++;}}
INLINE int iptuple(__u8 *ip,struct flow *f){
 __u32 off=0;if(ip[0]>>4==4){
 off=(ip[0]&15)*4;if(off<20||off>60||(ip[6]&0x3f)||ip[7])return 0;
 if(ip[12]==127||ip[16]==127)return 0;
 f->src[10]=f->src[11]=f->dst[10]=f->dst[11]=255;__builtin_memcpy(f->src+12,ip+12,4);__builtin_memcpy(f->dst+12,ip+16,4);f->proto=ip[9];
 }else if(ip[0]>>4==6){off=40;__builtin_memcpy(f->src,ip+8,16);__builtin_memcpy(f->dst,ip+24,16);f->proto=ip[6];}else return 0;
 return (f->proto==6||f->proto==17)?off:0;
}
INLINE int socket_count(struct __sk_buff *skb,__u32 in,__u64 cookie){
 __u32 i=0,idx=skb->ifindex;struct settings *cfg=get(&path_config,&i);if(!cfg||!idx)return 1;
 __u64 g=groupid(skb);if(!g||(!get(&container_ids,&g)&&!get(&host_bridges,&idx)))return 1;
 // ifindex 1 may also be a namespace-local lo; never count loopback.
 if(idx==1)return 1;
 struct row r={.group=g,.cookie=cookie,.ingress=in,.idx=idx,.slice=(ktime()+cfg->offset)/30000000000ULL};
 __u8 ip[40]={};__u8 first=0;if(load(skb,0,&first,1))return 1;
 if(first>>4==4){if(load(skb,0,ip,20))return 1;}else if(first>>4==6){if(load(skb,0,ip,40))return 1;}else return 1;
 int off=iptuple(ip,&r.tuple);if(!off||load(skb,off,&r.tuple.sport,4)){if(get(&container_ids,&g))loss(r.slice);return 1;}
 __u64 zero=0,*n=get(&path_sockets,&r);if(!n){put(&path_sockets,&r,&zero,BPF_NOEXIST);n=get(&path_sockets,&r);}
 if(n)__sync_fetch_and_add(n,skb->len);else loss(r.slice);return 1;
}
MAP(socket_namespaces,__u64,__u64,BPF_MAP_TYPE_LRU_HASH,4096);
static __u64 (*socket_id)(void*)=(void*)BPF_FUNC_get_socket_cookie;
static __u64 (*current_group)(void)=(void*)BPF_FUNC_get_current_cgroup_id;
static __u64 (*socket_ns)(void*)=(void*)BPF_FUNC_get_netns_cookie;
SEC("cgroup/sock_create") int remember_ns(struct bpf_sock *sk){
 __u64 g=current_group();if(get(&container_ids,&g)){__u64 id=socket_id(sk),ns=socket_ns(sk);if(id && ns)put(&socket_namespaces,&id,&ns,BPF_ANY);}return 1;
}
INLINE __u64 known_ns(struct __sk_buff *skb){__u64 g=groupid(skb);if(!get(&container_ids,&g))return 0;__u64 id=socket_id(skb),*ns=get(&socket_namespaces,&id);return ns?*ns:0;}
SEC("cgroup_skb/ingress") int path_in(struct __sk_buff *skb){return socket_count(skb,1,known_ns(skb));}
SEC("cgroup_skb/egress") int path_out(struct __sk_buff *skb){return socket_count(skb,0,known_ns(skb));}
SEC("cgroup_skb/ingress") int host_path_in(struct __sk_buff *skb){return socket_count(skb,1,socket_ns(skb));}
SEC("cgroup_skb/egress") int host_path_out(struct __sk_buff *skb){return socket_count(skb,0,socket_ns(skb));}
struct ns_common{__u32 inum;}CORE;
struct net{struct ns_common ns;}CORE;
struct net_device{int ifindex;struct {struct net *net;} nd_net;}CORE;
struct dst_entry{struct net_device *dev;}CORE;
struct sk_buff{struct net_device *dev;unsigned long _skb_refdst;unsigned char *head;__u16 network_header;__u32 tail;}CORE;
#define READ(v,x) probe(&(v),sizeof(v),&(x))
INLINE int forward(struct sk_buff *skb){
 __u32 zero=0;struct settings *cfg=get(&path_config,&zero);if(!cfg||!skb)return 0;
 struct net_device *in=0,*out=0;struct net *net=0;__u32 ns=0,tail=0;unsigned long dst=0;__u8 *head=0;__u16 nh=0;
 struct witness k={};if(READ(in,skb->dev)||!in||READ(net,in->nd_net.net)||!net||READ(ns,net->ns.inum)||ns!=cfg->netns)return 0;
 if(READ(k.in,in->ifindex)||READ(dst,skb->_skb_refdst)||!(dst&~1UL)||READ(out,((struct dst_entry*)(dst&~1UL))->dev)||!out||READ(k.out,out->ifindex))return 0;
 if(!get(&host_bridges,&k.in)&&!get(&host_bridges,&k.out))return 0;
 if(READ(head,skb->head)||!head||READ(nh,skb->network_header)||READ(tail,skb->tail)||nh+20>tail)return 0;
 __u8 ip[40]={};if(probe(ip,20,head+nh))return 0;
 if(ip[0]>>4==6&&(nh+40>tail||probe(ip,40,head+nh)))return 0;
 int off=iptuple(ip,&k.tuple);if(!off||nh+off+4>tail||probe(&k.tuple.sport,4,head+nh+off))return 0;
 k.slice=(ktime()+cfg->offset)/30000000000ULL;__u8 one=1;
 if(!get(&path_witness,&k)&&put(&path_witness,&k,&one,BPF_ANY))loss(k.slice);
 return 0;
}
SEC("fentry/ip_forward") int forward4(__u64 *ctx){return forward((void*)ctx[0]);}
SEC("fentry/ip6_forward") int forward6(__u64 *ctx){return forward((void*)ctx[0]);}
char path_license[] SEC("license")="GPL";
