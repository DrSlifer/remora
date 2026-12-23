//go:build ignore

// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
//
// remora's kernel side. Attached through links to Docker's cgroup folder
// only, so it runs for container processes and never for the host's.
//
// Rule for every program here: return 1 ("allow") on every path. These hooks
// can drop traffic if they return 0, and remora must never change what a
// container's traffic does.

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "remora.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define SKF_CONNECTED 1 /* daddr/dport came from connect() or sendmsg() */
#define SKF_DONE 2      /* TCP: stop looking at this socket's payloads */
#define SKF_HTTP 4      /* TCP: plain HTTP, keep reading request lines */

/* Per-socket state, freed by the kernel with the socket. */
struct sk_info {
	__u8 daddr[16];
	__u16 dport;
	__u8 flags;
	__u8 pad[5];
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sk_info);
} socks SEC(".maps");

/* UDP destinations already reported, so a chatty UDP client (DHT, game
 * servers) produces one event per destination every UDP_REPORT_NS, not one
 * per packet. */
struct udp_key {
	__u64 cgroup;
	__u8 daddr[16];
	__u16 dport;
	__u8 pad[6];
};

struct udp_val {
	__u64 last;
	__u32 count;
	__u32 pad;
};

#define UDP_REPORT_NS (30ULL * 1000000000ULL)

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct udp_key);
	__type(value, struct udp_val);
} udp_seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

/* Make bpf2go emit Go types for the event structs. */
const struct conn_ev *unused_conn_ev __attribute__((unused));
const struct data_ev *unused_data_ev __attribute__((unused));

static __always_inline void count(__u32 c)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &c);
	if (v)
		*v += 1; /* per-CPU slot: no atomics needed */
}

static __always_inline void set_v4(__u8 *dst, __u32 ip4)
{
	__builtin_memset(dst, 0, 10);
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &ip4, 4);
}

static __always_inline void emit_conn(void *ctx, __u64 cookie, const __u8 *daddr,
				      __u16 dport, __u8 proto, __u32 n)
{
	struct conn_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(CNT_RINGBUF_FULL);
		return;
	}
	e->ts = bpf_ktime_get_ns();
	e->cgroup = bpf_get_current_cgroup_id();
	e->cookie = cookie;
	__builtin_memcpy(e->daddr, daddr, 16);
	e->type = EV_CONNECT;
	e->count = n;
	e->dport = dport;
	e->proto = proto;
	__builtin_memset(e->pad, 0, sizeof(e->pad));
	bpf_ringbuf_submit(e, 0);
}

/* Runs in the calling process for connect() and UDP sendmsg(), before NAT
 * rewrites the destination. */
static __always_inline void on_addr(struct bpf_sock_addr *ctx, int v6, int is_connect)
{
	__u8 daddr[16];
	if (v6) {
		__u32 a0 = ctx->user_ip6[0], a1 = ctx->user_ip6[1];
		__u32 a2 = ctx->user_ip6[2], a3 = ctx->user_ip6[3];
		__builtin_memcpy(daddr, &a0, 4);
		__builtin_memcpy(daddr + 4, &a1, 4);
		__builtin_memcpy(daddr + 8, &a2, 4);
		__builtin_memcpy(daddr + 12, &a3, 4);
	} else {
		set_v4(daddr, ctx->user_ip4);
	}
	__u16 dport = bpf_ntohs((__u16)ctx->user_port);
	__u8 proto = (__u8)ctx->protocol;

	struct bpf_sock *sk = ctx->sk;
	if (sk) {
		struct sk_info *si = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (si) {
			__builtin_memcpy(si->daddr, daddr, 16);
			si->dport = dport;
			si->flags = SKF_CONNECTED;
		}
	}

	__u64 cookie = bpf_get_socket_cookie(ctx);
	if (proto == IPPROTO_TCP) {
		if (is_connect)
			emit_conn(ctx, cookie, daddr, dport, proto, 1);
		return;
	}
	if (proto != IPPROTO_UDP)
		return;

	struct udp_key k = {};
	k.cgroup = bpf_get_current_cgroup_id();
	__builtin_memcpy(k.daddr, daddr, 16);
	k.dport = dport;
	__u64 now = bpf_ktime_get_ns();
	struct udp_val *v = bpf_map_lookup_elem(&udp_seen, &k);
	if (!v) {
		struct udp_val nv = {.last = now, .count = 0};
		bpf_map_update_elem(&udp_seen, &k, &nv, BPF_ANY);
		emit_conn(ctx, cookie, daddr, dport, proto, 1);
		return;
	}
	__u32 n = __sync_fetch_and_add(&v->count, 1) + 1;
	if (now - v->last > UDP_REPORT_NS) {
		v->last = now;
		v->count = 0;
		emit_conn(ctx, cookie, daddr, dport, proto, n);
	}
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	on_addr(ctx, 0, 1);
	return 1;
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	on_addr(ctx, 1, 1);
	return 1;
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	on_addr(ctx, 0, 0);
	return 1;
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *ctx)
{
	on_addr(ctx, 1, 0);
	return 1;
}

static __always_inline void emit_data(struct __sk_buff *skb, __u32 type, __u32 poff,
				      const __u8 *daddr, __u16 dport, __u8 proto)
{
	struct data_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(CNT_RINGBUF_FULL);
		return;
	}
	e->h.ts = bpf_ktime_get_ns();
	e->h.cgroup = bpf_skb_cgroup_id(skb);
	e->h.cookie = bpf_get_socket_cookie(skb);
	__builtin_memcpy(e->h.daddr, daddr, 16);
	e->h.type = type;
	e->h.count = 1;
	e->h.dport = dport;
	e->h.proto = proto;
	__builtin_memset(e->h.pad, 0, sizeof(e->h.pad));

	__u32 total = skb->len > poff ? skb->len - poff : 0;
	__u32 n = total > DATA_LEN ? DATA_LEN : total;
	e->total = total;
	e->len = 0;
	if (n > 0) {
		asm volatile("" : "+r"(n));
		n = ((n - 1) & (DATA_LEN - 1)) + 1;
		if (bpf_skb_load_bytes(skb, poff, e->data, n) == 0)
			e->len = n;
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int is_method(const __u8 *h)
{
	switch (h[0]) {
	case 'G': return h[1] == 'E' && h[2] == 'T' && h[3] == ' ';
	case 'P': return (h[1] == 'O' && h[2] == 'S' && h[3] == 'T') ||
			 (h[1] == 'U' && h[2] == 'T' && h[3] == ' ') ||
			 (h[1] == 'A' && h[2] == 'T' && h[3] == 'C');
	case 'H': return h[1] == 'E' && h[2] == 'A' && h[3] == 'D';
	case 'D': return h[1] == 'E' && h[2] == 'L' && h[3] == 'E';
	case 'O': return h[1] == 'P' && h[2] == 'T' && h[3] == 'I';
	}
	return 0;
}

static __always_inline void on_skb(struct __sk_buff *skb, int out)
{
	__u32 off;
	__u8 proto;
	__u8 daddr[16];

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 vihl;
		__u16 frag;
		__u32 a;
		if (bpf_skb_load_bytes(skb, 0, &vihl, 1))
			return;
		off = (vihl & 0x0f) * 4;
		if (off < 20)
			return;
		if (bpf_skb_load_bytes(skb, 6, &frag, 2) || (bpf_ntohs(frag) & 0x1fff))
			return; /* not the first fragment: no transport header */
		if (bpf_skb_load_bytes(skb, 9, &proto, 1))
			return;
		if (bpf_skb_load_bytes(skb, out ? 16 : 12, &a, 4))
			return;
		set_v4(daddr, a);
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		off = 40; /* extension headers are not followed */
		if (bpf_skb_load_bytes(skb, 6, &proto, 1))
			return;
		if (bpf_skb_load_bytes(skb, out ? 24 : 8, daddr, 16))
			return;
	} else {
		return;
	}
	if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
		return;

	__u16 ports[2];
	if (bpf_skb_load_bytes(skb, off, ports, 4))
		return;
	__u16 sport = bpf_ntohs(ports[0]);
	__u16 dport = bpf_ntohs(ports[1]);

	struct bpf_sock *sk = skb->sk;
	if (sk)
		sk = bpf_sk_fullsock(sk);

	if (proto == IPPROTO_UDP) {
		if (!out) {
			if (sport == 53) /* daddr holds the replying server here */
				emit_data(skb, EV_DNS_REPLY, off + 8, daddr, sport, proto);
			return;
		}
		struct sk_info *si = 0;
		if (sk)
			si = bpf_sk_storage_get(&socks, sk, 0, 0);
		if (si && (si->flags & SKF_CONNECTED)) {
			/* Docker rewrites 127.0.0.11:53 to another port before this
			 * hook, so trust what the app asked for. */
			if (si->dport != 53 && dport != 53)
				return;
			emit_data(skb, EV_DNS_QUERY, off + 8, si->daddr, si->dport, proto);
		} else if (dport == 53) {
			emit_data(skb, EV_DNS_QUERY, off + 8, daddr, dport, proto);
		}
		return;
	}

	/* TCP: only outgoing payloads, and only until the socket is classified. */
	if (!out || !sk)
		return;
	struct sk_info *si = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!si || (si->flags & SKF_DONE))
		return;
	__u8 doff;
	if (bpf_skb_load_bytes(skb, off + 12, &doff, 1))
		return;
	__u32 p = off + ((__u32)(doff >> 4) * 4);
	if (p + 6 > skb->len)
		return; /* no payload yet (SYN, ACK) */
	__u8 h[6];
	if (bpf_skb_load_bytes(skb, p, h, 6))
		return;

	const __u8 *dst = daddr;
	__u16 dp = dport;
	if (si->flags & SKF_CONNECTED) {
		dst = si->daddr;
		dp = si->dport;
	}
	if (h[0] == 0x16 && h[1] == 0x03) {
		if (h[5] == 0x01) /* ClientHello; ServerHello (2) means we're the server */
			emit_data(skb, EV_TLS, p, dst, dp, proto);
		si->flags |= SKF_DONE;
		return;
	}
	if (is_method(h)) {
		si->flags |= SKF_HTTP;
		emit_data(skb, EV_HTTP, p, dst, dp, proto);
		return;
	}
	if (!(si->flags & SKF_HTTP))
		si->flags |= SKF_DONE;
}

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	on_skb(skb, 1);
	return 1;
}

SEC("cgroup_skb/ingress")
int ingress(struct __sk_buff *skb)
{
	on_skb(skb, 0);
	return 1;
}
