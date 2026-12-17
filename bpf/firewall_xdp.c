// ServLab Firewall XDP MVP. IPv4 only; XDP sees ingress packets on the attached device.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define GROUP_INPUT 1
#define GROUP_OUTPUT 2
#define GROUP_FORWARDING 3
#define ACTION_ALLOW 1
#define ACTION_DROP 2
#define PROTO_TCP 6
#define PROTO_UDP 17

struct selector_key { __u8 group; __u8 proto; __u8 pad[2]; __u16 port; __u8 tail[2]; };
struct source_key { __u32 prefixlen; __u8 group; __u8 pad[3]; __u8 addr[4]; };

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, struct selector_key); __type(value, __u8); } selector_rules SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 8192); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct source_key); __type(value, __u8); } source_rules SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, __u8); } group_defaults SEC(".maps");

static __always_inline int decision(__u8 group, __u8 proto, __u16 port, __u32 src)
{
    struct selector_key sk = {.group=group, .proto=proto, .port=port};
    __u8 *a = bpf_map_lookup_elem(&selector_rules, &sk);
    if (!a && port) { sk.port=0; a=bpf_map_lookup_elem(&selector_rules, &sk); }
    if (!a && proto) { sk.proto=0; sk.port=port; a=bpf_map_lookup_elem(&selector_rules, &sk); }
    if (!a && proto && port) { sk.proto=0; sk.port=0; a=bpf_map_lookup_elem(&selector_rules, &sk); }
    int selector_action = a ? *a : 0;

    struct source_key ik = {.prefixlen=40, .group=group};
    __builtin_memcpy(ik.addr, &src, sizeof(src));
    __u8 *ip_action = bpf_map_lookup_elem(&source_rules, &ik);
    // Fail-closed conflict policy: an applicable DROP wins over ALLOW.
    if ((selector_action == ACTION_DROP) || (ip_action && *ip_action == ACTION_DROP)) return ACTION_DROP;
    if (selector_action == ACTION_ALLOW || (ip_action && *ip_action == ACTION_ALLOW)) return ACTION_ALLOW;
    __u32 k=group; __u8 *d=bpf_map_lookup_elem(&group_defaults, &k);
    return d ? *d : (group == GROUP_INPUT ? ACTION_DROP : ACTION_ALLOW);
}

SEC("xdp") int servlab_firewall(struct xdp_md *ctx)
{
    void *data=(void *)(long)ctx->data, *end=(void *)(long)ctx->data_end;
    struct ethhdr *eth=data;
    if ((void *)(eth+1)>end || bpf_ntohs(eth->h_proto)!=ETH_P_IP) return XDP_PASS;
    struct iphdr *ip=(void *)(eth+1);
    if ((void *)(ip+1)>end || ip->ihl<5 || (void *)ip+ip->ihl*4>end) return XDP_PASS;
    // This program is attached to ingress. Forwarded traffic is not distinguishable
    // from local input at XDP; currently classify all ingress IPv4 as input.
    __u8 proto=ip->protocol; __u16 port=0;
    if (proto==PROTO_TCP) { struct tcphdr *t=(void *)ip+ip->ihl*4; if ((void *)(t+1)>end) return XDP_PASS; port=bpf_ntohs(t->dest); }
    else if (proto==PROTO_UDP) { struct udphdr *u=(void *)ip+ip->ihl*4; if ((void *)(u+1)>end) return XDP_PASS; port=bpf_ntohs(u->dest); }
    else return XDP_PASS;
    int act=decision(GROUP_INPUT, proto, port, ip->saddr);
    return act==ACTION_DROP ? XDP_DROP : XDP_PASS;
}
char LICENSE[] SEC("license")="GPL";
