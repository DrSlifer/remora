//go:build ignore

// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
//
// remora's kernel side. Attached through links to Docker's cgroup folder
// only, so it runs for container processes and never for the host's.
//
// Rule for every program here: return 1 ("allow") on every path. These hooks
// can drop traffic if they return 0, and remora must never change what a
// container's traffic does.
//
// Cost matters: the packet hooks run for every packet every container sends
// or receives, and almost all of those are of no interest. They read headers
// straight from the packet and leave as early as they can.

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "remora.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define SKF_CONNECTED 1 /* daddr/dport came from connect() or a DNS sendmsg() */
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

/* Destinations and server ports already reported, so a chatty client or a
 * busy server produces one event per key every REPORT_NS. */
#define SEEN_UDP 1
#define SEEN_TCP 2
#define SEEN_SERVE 3

struct seen_key {
	__u64 cgroup;
	__u8 addr[16];
	__u16 port;
	__u8 kind;
	__u8 pad[5];
};

struct seen_val {
	__u64 last;
	__u32 count;
	__u32 pad;
};

#define REPORT_NS (30ULL * 1000000000ULL)

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct seen_key);
	__type(value, struct seen_val);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct budget);
} budgets SEC(".maps");

/* Cgroups of containers on the "don't record" list, kept current by remora. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} skip SEC(".maps");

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

/* Make bpf2go emit Go types for these structs. */
const struct conn_ev *unused_conn_ev __attribute__((unused));
const struct data_ev *unused_data_ev __attribute__((unused));
const struct budget *unused_budget __attribute__((unused));

static __always_inline void count(__u32 c)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &c);
	if (v)
		*v += 1; /* per-CPU slot: no atomics needed */
}

static __always_inline int skipped(__u64 cg)
{
	if (bpf_map_lookup_elem(&skip, &cg)) {
		count(CNT_SKIPPED);
		return 1;
	}
	return 0;
}

static __always_inline void set_v4(__u8 *dst, __u32 ip4)
{
	__builtin_memset(dst, 0, 10);
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &ip4, 4);
}

/* spend takes one new destination's worth of budget from the container,
 * or counts the destination as over budget and returns 0. */
static __always_inline int spend(__u64 cg, __u8 proto)
{
	__u64 now = bpf_ktime_get_ns();
	struct budget *b = bpf_map_lookup_elem(&budgets, &cg);
	if (!b) {
		struct budget nb = {.last = now, .credit = BUDGET_MAX_NS - BUDGET_COST_NS};
		bpf_map_update_elem(&budgets, &cg, &nb, BPF_NOEXIST);
		return 1;
	}
	__u64 credit = b->credit + (now - b->last);
	if (credit > BUDGET_MAX_NS)
		credit = BUDGET_MAX_NS;
	b->last = now;
	if (credit >= BUDGET_COST_NS) {
		b->credit = credit - BUDGET_COST_NS;
		return 1;
	}
	b->credit = credit;
	/* Two fixed-offset adds: a branch picking one field compiles to a
	 * variable offset, which the verifier refuses without CAP_PERFMON. */
	__u64 tcp = proto == IPPROTO_TCP;
	__sync_fetch_and_add(&b->over_tcp, tcp);
	__sync_fetch_and_add(&b->over_udp, 1 - tcp);
	return 0;
}

static __always_inline void emit_conn(__u64 cg, __u64 cookie, __u32 type, const __u8 *daddr,
				      __u16 dport, const __u8 *saddr, __u8 proto, __u32 n)
{
	struct conn_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(CNT_RINGBUF_FULL);
		return;
	}
	e->ts = bpf_ktime_get_ns();
	e->cgroup = cg;
	e->cookie = cookie;
	__builtin_memcpy(e->daddr, daddr, 16);
	if (saddr)
		__builtin_memcpy(e->saddr, saddr, 16);
	else
		__builtin_memset(e->saddr, 0, 16);
	e->type = type;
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
	__u64 cg = bpf_get_current_cgroup_id();
	if (skipped(cg))
		return;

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
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return;

	/* The per-socket note is needed for connected sockets (TLS and HTTP
	 * name the destination the app asked for) and for DNS sends, where
	 * Docker rewrites 127.0.0.11:53 before the packet hook sees it. Other
	 * UDP sends only clear a stale note. */
	struct bpf_sock *sk = ctx->sk;
	if (sk) {
		if (is_connect || dport == 53) {
			struct sk_info *si = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
			if (si) {
				__builtin_memcpy(si->daddr, daddr, 16);
				si->dport = dport;
				si->flags = SKF_CONNECTED;
			}
		} else {
			struct sk_info *si = bpf_sk_storage_get(&socks, sk, 0, 0);
			if (si)
				si->flags &= ~SKF_CONNECTED;
		}
	}
	if (proto == IPPROTO_TCP && !is_connect)
		return;

	struct seen_key k = {};
	k.cgroup = cg;
	__builtin_memcpy(k.addr, daddr, 16);
	k.port = dport;
	k.kind = proto == IPPROTO_TCP ? SEEN_TCP : SEEN_UDP;
	__u64 now = bpf_ktime_get_ns();
	struct seen_val *v = bpf_map_lookup_elem(&seen, &k);
	if (!v) {
		if (!spend(cg, proto))
			return; /* over budget: counted, nothing else */
		struct seen_val nv = {.last = now, .count = 0};
		bpf_map_update_elem(&seen, &k, &nv, BPF_ANY);
		emit_conn(cg, bpf_get_socket_cookie(ctx), EV_CONNECT, daddr, dport, 0, proto, 1);
		return;
	}
	if (proto == IPPROTO_TCP) {
		/* Every TCP connection is reported, so its TLS or HTTP name can be
		 * matched to it. Known destinations don't use budget. */
		v->last = now;
		emit_conn(cg, bpf_get_socket_cookie(ctx), EV_CONNECT, daddr, dport, 0, proto, 1);
		return;
	}
	__u32 n = __sync_fetch_and_add(&v->count, 1) + 1;
	if (now - v->last > REPORT_NS) {
		v->last = now;
		v->count = 0;
		emit_conn(cg, bpf_get_socket_cookie(ctx), EV_CONNECT, daddr, dport, 0, proto, n);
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

static __always_inline void emit_data(struct __sk_buff *skb, __u64 cg, __u32 type, __u32 poff,
				      const __u8 *daddr, __u16 dport, const __u8 *saddr, __u8 proto)
{
	struct data_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(CNT_RINGBUF_FULL);
		return;
	}
	e->h.ts = bpf_ktime_get_ns();
	e->h.cgroup = cg;
	e->h.cookie = bpf_get_socket_cookie(skb);
	__builtin_memcpy(e->h.daddr, daddr, 16);
	__builtin_memcpy(e->h.saddr, saddr, 16);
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

/* What the packet hooks need from the headers. */
struct pkt {
	__u32 l4;    /* offset of the TCP/UDP header */
	__u32 poff;  /* offset of the payload */
	__u16 sport, dport;
	__u8 proto;
	__u8 flags;  /* TCP flags */
	__u8 v6;
	__u8 pad;
	__u32 saddr4, daddr4; /* IPv4 only; IPv6 addresses are read on demand */
};

/* parse reads the headers straight from the packet. It returns 0 for a
 * packet remora can skip, and falls back to bpf_skb_load_bytes when the
 * headers aren't all in the packet's linear area, or when an IPv4 header
 * carries options: direct reads must use constant offsets, because a
 * variable offset into the packet needs CAP_PERFMON, which remora doesn't
 * take. */
static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	__u32 l4;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = data;
		if ((void *)(ip + 1) > end)
			goto slow;
		if (ip->frag_off & bpf_htons(0x1fff))
			return 0; /* not the first fragment: no transport header */
		if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
			return 0;
		if (ip->ihl != 5)
			goto slow; /* IP options: rare */
		l4 = 20;
		p->proto = ip->protocol;
		p->saddr4 = ip->saddr;
		p->daddr4 = ip->daddr;
		p->v6 = 0;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = data;
		if ((void *)(ip6 + 1) > end)
			goto slow;
		if (ip6->nexthdr != IPPROTO_TCP && ip6->nexthdr != IPPROTO_UDP)
			return 0; /* extension headers are not followed */
		l4 = 40;
		p->proto = ip6->nexthdr;
		p->v6 = 1;
	} else {
		return 0;
	}
	p->l4 = l4;

	if (p->proto == IPPROTO_UDP) {
		struct udphdr *uh = p->v6 ? data + 40 : data + 20;
		if ((void *)(uh + 1) > end)
			goto slow;
		p->sport = bpf_ntohs(uh->source);
		p->dport = bpf_ntohs(uh->dest);
		p->poff = l4 + 8;
		p->flags = 0;
		return 1;
	}
	struct tcphdr *th = p->v6 ? data + 40 : data + 20;
	if ((void *)(th + 1) > end)
		goto slow;
	p->sport = bpf_ntohs(th->source);
	p->dport = bpf_ntohs(th->dest);
	p->poff = l4 + th->doff * 4;
	p->flags = ((__u8 *)th)[13];
	return 1;

slow:
	count(CNT_SLOW_PARSE);
	{
		__u8 b[20];
		if (bpf_skb_load_bytes(skb, 0, b, 20))
			return 0;
		if (skb->protocol == bpf_htons(ETH_P_IP)) {
			if (((__u16)b[6] << 8 | b[7]) & 0x1fff)
				return 0;
			p->proto = b[9];
			l4 = (b[0] & 0x0f) * 4;
			if (l4 < 20)
				return 0;
			__builtin_memcpy(&p->saddr4, b + 12, 4);
			__builtin_memcpy(&p->daddr4, b + 16, 4);
			p->v6 = 0;
		} else {
			p->proto = b[6];
			l4 = 40;
			p->v6 = 1;
		}
		if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP)
			return 0;
		p->l4 = l4;
		__u8 t[14];
		if (bpf_skb_load_bytes(skb, l4, t, 14))
			return 0;
		p->sport = (__u16)t[0] << 8 | t[1];
		p->dport = (__u16)t[2] << 8 | t[3];
		if (p->proto == IPPROTO_UDP) {
			p->poff = l4 + 8;
			p->flags = 0;
		} else {
			p->poff = l4 + (__u32)(t[12] >> 4) * 4;
			p->flags = t[13];
		}
		return 1;
	}
}

/* addrs fills src and dst (16 bytes each) for an event. */
static __always_inline int addrs(struct __sk_buff *skb, const struct pkt *p, __u8 *src, __u8 *dst)
{
	if (!p->v6) {
		set_v4(src, p->saddr4);
		set_v4(dst, p->daddr4);
		return 0;
	}
	if (bpf_skb_load_bytes(skb, 8, src, 16) || bpf_skb_load_bytes(skb, 24, dst, 16))
		return -1;
	return 0;
}

#define TCP_SYN 0x02
#define TCP_ACK 0x10

SEC("cgroup_skb/ingress")
int ingress(struct __sk_buff *skb)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	if (skipped(cg))
		return 1;
	struct pkt p = {};
	if (!parse(skb, &p))
		return 1;
	__u8 src[16], dst[16];

	if (p.proto == IPPROTO_UDP) {
		if (p.sport != 53)
			return 1;
		if (addrs(skb, &p, src, dst))
			return 1;
		/* daddr: the replying server; saddr: the local address */
		emit_data(skb, cg, EV_DNS_REPLY, p.poff, src, p.sport, dst, p.proto);
		return 1;
	}

	/* A SYN arrives at a listening socket: this container serves on this
	 * port. Every other TCP packet ends here. */
	if ((p.flags & (TCP_SYN | TCP_ACK)) != TCP_SYN)
		return 1;
	if (addrs(skb, &p, src, dst))
		return 1;
	struct seen_key k = {};
	k.cgroup = cg;
	__builtin_memcpy(k.addr, dst, 16);
	k.port = p.dport;
	k.kind = SEEN_SERVE;
	__u64 now = bpf_ktime_get_ns();
	struct seen_val *v = bpf_map_lookup_elem(&seen, &k);
	if (v) {
		if (now - v->last <= REPORT_NS)
			return 1;
		v->last = now;
	} else {
		struct seen_val nv = {.last = now};
		bpf_map_update_elem(&seen, &k, &nv, BPF_ANY);
	}
	/* daddr: local address and port; saddr: the connecting peer */
	emit_conn(cg, bpf_get_socket_cookie(skb), EV_SERVE, dst, p.dport, src, p.proto, 1);
	return 1;
}

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	__u64 cg = bpf_skb_cgroup_id(skb);
	if (skipped(cg))
		return 1;
	struct pkt p = {};
	if (!parse(skb, &p))
		return 1;
	__u8 src[16], dst[16];

	if (p.proto == IPPROTO_UDP) {
		/* DNS: port 53, or Docker's resolver after its rewrite. Only then
		 * is the socket's note needed. */
		int docker_dns = !p.v6 && p.daddr4 == bpf_htonl(0x7f00000b); /* 127.0.0.11 */
		if (p.dport != 53 && !docker_dns)
			return 1;
		if (addrs(skb, &p, src, dst))
			return 1;
		struct bpf_sock *sk = skb->sk;
		struct sk_info *si = 0;
		if (sk && (sk = bpf_sk_fullsock(sk)))
			si = bpf_sk_storage_get(&socks, sk, 0, 0);
		if (si && (si->flags & SKF_CONNECTED)) {
			if (si->dport == 53)
				emit_data(skb, cg, EV_DNS_QUERY, p.poff, si->daddr, si->dport, src, p.proto);
		} else if (p.dport == 53) {
			emit_data(skb, cg, EV_DNS_QUERY, p.poff, dst, p.dport, src, p.proto);
		}
		return 1;
	}

	/* TCP: look at payloads until the socket is classified. Packets without
	 * a payload (ACKs) end here before touching the socket. */
	if (p.poff + 6 > skb->len)
		return 1;
	struct bpf_sock *sk = skb->sk;
	if (!sk || !(sk = bpf_sk_fullsock(sk)))
		return 1;
	struct sk_info *si = bpf_sk_storage_get(&socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!si || (si->flags & SKF_DONE))
		return 1;
	__u8 h[6];
	if (bpf_skb_load_bytes(skb, p.poff, h, 6))
		return 1;
	if (addrs(skb, &p, src, dst))
		return 1;

	const __u8 *d = dst;
	__u16 dp = p.dport;
	if (si->flags & SKF_CONNECTED) {
		d = si->daddr;
		dp = si->dport;
	}
	if (h[0] == 0x16 && h[1] == 0x03) {
		if (h[5] == 0x01) /* ClientHello; ServerHello (2) means we're the server */
			emit_data(skb, cg, EV_TLS, p.poff, d, dp, src, p.proto);
		si->flags |= SKF_DONE;
		return 1;
	}
	if (is_method(h)) {
		si->flags |= SKF_HTTP;
		emit_data(skb, cg, EV_HTTP, p.poff, d, dp, src, p.proto);
		return 1;
	}
	if (!(si->flags & SKF_HTTP))
		si->flags |= SKF_DONE;
	return 1;
}
