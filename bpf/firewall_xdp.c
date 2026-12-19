// ServLab Firewall packet path: XDP ingress + TC egress. IPv4 TCP/UDP MVP.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define GROUP_INPUT 1
#define GROUP_OUTPUT 2
#define GROUP_FORWARDING 3
#define ACTION_ALLOW 1
#define ACTION_DROP 2
#define PROTO_TCP 6
#define PROTO_UDP 17
#define TOKEN_SCALE 1000ULL

struct selector_key { __u8 group; __u8 proto; __u8 pad[2]; __u16 port; __u8 tail[2]; };
// Keep LPM data contiguous: group byte immediately followed by IPv4 address.
struct source_key { __u32 prefixlen; __u8 group; __u8 addr[4]; __u8 pad[3]; };
struct rule_value { __u8 action; __u8 has_source; __u8 pad[2]; __u32 rule_id; __u32 rate_count; __u32 window_seconds; __u32 source_prefix_bits; __u8 source_ip[4]; };
struct rate_key { __u32 source; __u8 group; __u8 pad[3]; __u32 rule_id; };
struct rate_value { struct bpf_spin_lock lock; __u32 pad; __u64 last_ns; __u64 tokens_scaled; };

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, struct selector_key); __type(value, struct rule_value); } selector_rules SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 8192); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct source_key); __type(value, struct rule_value); } source_rules SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, __u8); } group_defaults SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536); __type(key, struct rate_key); __type(value, struct rate_value); } rate_states SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 8192); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct source_key); __type(value, __u8); } whitelist_sources SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 65536); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct source_key); __type(value, __u64); } banned_sources SEC(".maps");

static __always_inline int rate_exceeded(struct rule_value *rule, __u8 group, __u32 source)
{
    if (!rule || !rule->rate_count || !rule->window_seconds) return 0;
    __u32 rate_count=rule->rate_count;
    __u32 window_seconds=rule->window_seconds;
    struct rate_key key = {.source=source, .group=group, .rule_id=rule->rule_id};
    struct rate_value zero = {};
    struct rate_value *state = bpf_map_lookup_elem(&rate_states, &key);
    if (!state) {
        bpf_map_update_elem(&rate_states, &key, &zero, BPF_NOEXIST);
        state = bpf_map_lookup_elem(&rate_states, &key);
        if (!state) return 1; // fail closed if the limiter state cannot be allocated
    }
    __u64 now=bpf_ktime_get_ns();
    __u64 cap=(__u64)rate_count*TOKEN_SCALE;
    int exceeded=0;
    bpf_spin_lock(&state->lock);
    if (!state->last_ns) { state->last_ns=now; state->tokens_scaled=cap; }
    else {
        __u64 elapsed=now-state->last_ns;
        __u64 window_ns=(__u64)window_seconds*1000000000ULL;
        if (elapsed>=window_ns) state->tokens_scaled=cap;
        else {
            __u64 whole=elapsed/1000000000ULL;
            __u64 rem=elapsed%1000000000ULL;
            __u64 refill=(whole*rate_count*TOKEN_SCALE)/window_seconds;
            refill+=((rem*rate_count/window_seconds)*TOKEN_SCALE)/1000000000ULL;
            state->tokens_scaled+=refill;
            if (state->tokens_scaled>cap) state->tokens_scaled=cap;
        }
        state->last_ns=now;
    }
    if (state->tokens_scaled<TOKEN_SCALE) exceeded=1;
    else state->tokens_scaled-=TOKEN_SCALE;
    bpf_spin_unlock(&state->lock);
    return exceeded;
}

static __always_inline int whitelisted(__u32 source)
{
    struct source_key key={.prefixlen=40,.group=0};
    __builtin_memcpy(key.addr,&source,4);
    return bpf_map_lookup_elem(&whitelist_sources,&key)!=0;
}

static __always_inline int banned(__u8 group, __u32 source)
{
    struct source_key key={.prefixlen=40,.group=group};
    __builtin_memcpy(key.addr,&source,4);
    __u64 *expiry=bpf_map_lookup_elem(&banned_sources,&key);
    if (!expiry) return 0;
    if (*expiry>bpf_ktime_get_ns()) return 1;
    bpf_map_delete_elem(&banned_sources,&key);
    return 0;
}

static __always_inline int apply_rule(struct rule_value *r,__u8 group,__u32 source)
{
    if (!r) return 0;
    if (r->action==ACTION_DROP) return ACTION_DROP;
    if (r->action==ACTION_ALLOW && rate_exceeded(r,group,source)) return ACTION_DROP;
    return r->action;
}

static __always_inline int rule_matches_source(struct rule_value *r,__u32 src)
{
    if (!r || !r->has_source) return 1;
    const __u8 *addr=(const __u8 *)&src;
    __u32 bits=r->source_prefix_bits;
#pragma unroll
    for (int i=0;i<4;i++) {
        if (bits>=8) { if (addr[i]!=r->source_ip[i]) return 0; bits-=8; }
        else if (bits>0) { __u8 mask=(__u8)(0xff << (8-bits)); if ((addr[i]&mask)!=(r->source_ip[i]&mask)) return 0; bits=0; }
    }
    return 1;
}

static __always_inline int decision(__u8 group, __u8 proto, __u16 port, __u32 src)
{
    // Whitelisted source CIDRs are trusted across input/output/forwarding and bypass bans.
    if (whitelisted(src)) return ACTION_ALLOW;
    if (banned(group,src)) return ACTION_DROP;
    struct selector_key sk = {.group=group, .proto=proto, .port=port};
    struct rule_value *r = bpf_map_lookup_elem(&selector_rules, &sk);
    if (!rule_matches_source(r,src)) r=0;
    if (!r && port) { sk.port=0; r=bpf_map_lookup_elem(&selector_rules, &sk); if (!rule_matches_source(r,src)) r=0; }
    if (!r && proto) { sk.proto=0; sk.port=port; r=bpf_map_lookup_elem(&selector_rules, &sk); if (!rule_matches_source(r,src)) r=0; }
    if (!r && proto && port) { sk.proto=0; sk.port=0; r=bpf_map_lookup_elem(&selector_rules, &sk); if (!rule_matches_source(r,src)) r=0; }
    int selector_action=apply_rule(r,group,src);

    struct source_key ik = {.prefixlen=40, .group=group};
    __builtin_memcpy(ik.addr, &src, sizeof(src));
    struct rule_value *ip_rule = bpf_map_lookup_elem(&source_rules, &ik);
    int ip_action=apply_rule(ip_rule,group,src);
    // A matching DROP (including an exceeded allow-rate) always wins.
    if (selector_action==ACTION_DROP || ip_action==ACTION_DROP) return ACTION_DROP;
    if (selector_action==ACTION_ALLOW || ip_action==ACTION_ALLOW) return ACTION_ALLOW;
    __u32 k=group; __u8 *d=bpf_map_lookup_elem(&group_defaults,&k);
    return d ? *d : (group==GROUP_INPUT ? ACTION_DROP : ACTION_ALLOW);
}

static __always_inline int parse_ipv4(void *data, void *end, __u8 *proto, __u16 *port, __u32 *src)
{
    struct ethhdr *eth=data;
    if ((void *)(eth+1)>end || bpf_ntohs(eth->h_proto)!=ETH_P_IP) return 0;
    struct iphdr *ip=(void *)(eth+1);
    if ((void *)(ip+1)>end || ip->ihl<5 || (void *)ip+ip->ihl*4>end) return 0;
    *proto=ip->protocol; *port=0; *src=ip->saddr;
    if (*proto==PROTO_TCP) { struct tcphdr *t=(void *)ip+ip->ihl*4; if ((void *)(t+1)>end) return 0; *port=bpf_ntohs(t->dest); }
    else if (*proto==PROTO_UDP) { struct udphdr *u=(void *)ip+ip->ihl*4; if ((void *)(u+1)>end) return 0; *port=bpf_ntohs(u->dest); }
    else return 0;
    return 1;
}

SEC("xdp") int servlab_firewall(struct xdp_md *ctx)
{
    void *data=(void *)(long)ctx->data,*end=(void *)(long)ctx->data_end;
    __u8 proto;__u16 port;__u32 src;
    if (!parse_ipv4(data,end,&proto,&port,&src)) return XDP_PASS;
    return decision(GROUP_INPUT,proto,port,src)==ACTION_DROP?XDP_DROP:XDP_PASS;
}

// Attach at TC egress. ingress_ifindex != 0 marks routed/forwarded skbs;
// locally generated packets are classified as output.
SEC("classifier/egress") int servlab_tc_egress(struct __sk_buff *ctx)
{
    void *data=(void *)(long)ctx->data,*end=(void *)(long)ctx->data_end;
    __u8 proto;__u16 port;__u32 src;
    if (!parse_ipv4(data,end,&proto,&port,&src)) return TC_ACT_OK;
    __u8 group=ctx->ingress_ifindex?GROUP_FORWARDING:GROUP_OUTPUT;
    return decision(group,proto,port,src)==ACTION_DROP?TC_ACT_SHOT:TC_ACT_OK;
}
char LICENSE[] SEC("license")="GPL";
