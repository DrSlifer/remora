/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* Event layout shared by remora.bpf.c and the Go code (bpf2go -type). */
#ifndef REMORA_H
#define REMORA_H

#define DATA_LEN 4096 /* power of two: the copy length is masked with DATA_LEN-1 */

enum ev_type {
	EV_CONNECT = 1,   /* connect() or UDP send: destination before NAT */
	EV_DNS_QUERY = 2, /* outgoing UDP to port 53 */
	EV_DNS_REPLY = 3, /* incoming UDP from port 53 */
	EV_TLS = 4,       /* first TLS ClientHello on a TCP socket */
	EV_HTTP = 5,      /* outgoing TCP payload that starts with an HTTP method */
	EV_SERVE = 6,     /* a TCP socket that didn't connect() received data: a server port */
};

enum counter {
	CNT_RINGBUF_FULL = 0, /* events lost because userspace fell behind */
	CNT_SKIPPED = 1,      /* hook runs for containers on the "don't record" list */
	CNT_SLOW_PARSE = 2,   /* packets whose headers weren't in the linear area */
	CNT_MAX = 4,
};

/* Addresses are 16 bytes; IPv4 is stored IPv4-mapped (::ffff:a.b.c.d).
 *
 *   kind         daddr/dport            saddr
 *   CONNECT      destination asked for  (zero)
 *   DNS_QUERY,
 *   TLS, HTTP    destination asked for  packet source (the container's or host's address)
 *   DNS_REPLY    the replying server    packet destination (local address)
 *   SERVE        local address and port remote peer
 */
struct conn_ev {
	__u64 ts;     /* bpf_ktime_get_ns */
	__u64 cgroup; /* cgroup v2 ID (inode of the container's cgroup folder) */
	__u64 cookie; /* socket cookie */
	__u8 daddr[16];
	__u8 saddr[16];
	__u32 type;  /* enum ev_type */
	__u32 count; /* EV_CONNECT for UDP: sends since the last event for this destination */
	__u16 dport; /* host byte order */
	__u8 proto;  /* IPPROTO_TCP or IPPROTO_UDP */
	__u8 pad[5];
};

struct data_ev {
	struct conn_ev h;
	__u32 len;   /* bytes copied into data */
	__u32 total; /* payload bytes in the packet */
	__u8 data[DATA_LEN];
};

/* Per-container budget for new destinations: BUDGET_COST_NS of credit per
 * new destination (10 a second), up to BUDGET_MAX_NS of credit (a burst of
 * 200). Past it, the kernel only counts. */
#define BUDGET_COST_NS 100000000ULL
#define BUDGET_MAX_NS (200ULL * BUDGET_COST_NS)

struct budget {
	__u64 last;
	__u64 credit;
	__u64 over_tcp; /* new TCP destinations past the budget, since start */
	__u64 over_udp;
};

#endif
