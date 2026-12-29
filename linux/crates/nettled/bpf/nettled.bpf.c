// SPDX-License-Identifier: GPL-3.0-or-later
// Counts traffic per executable and remote endpoint, enforces blocks and speed limits, and copies
// DNS answers to the service. Packets are only dropped for executables listed in `rules`, for all
// when the whole computer has a limit, and for what `protection` turns on: blocked countries, new
// programs, and the VPN guard. Traffic inside this computer is never dropped.
// While websites are blocked, questions of programs to DNS servers go to a forwarder in the service.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

#define DNS_MAX 1024
#define NSEC 1000000000ULL
#define MIN_BURST (128 * 1024ULL)
#define LOOPBACK_IFINDEX 1
// Acknowledgements, and the start of a connection. They keep a slow connection responsive.
#define SMALL_PACKET 128

// Who opened a connection. UNKNOWN on TCP means accepted by a listening socket.
#define UNKNOWN 0
#define OUTGOING 1
#define INCOMING 2

// What `protection` turns on, which is also why something was refused.
#define ASK 1
#define COUNTRIES 2
#define VPN_GUARD 4
// The VPN guard leaves the local network alone.
#define GUARD_LAN 8

// What the service knows about a program, in `programs`.
#define MAY_CONNECT 1
#define ANY_COUNTRY 2
#define VPN_PROGRAM 4
#define ALWAYS_FREE 8

// In `addresses`.
#define DNS_SERVER 1
#define OWN_ADDRESS 2

#define DNS_PORT 53
// After this time without a sign of life, questions go to the DNS servers directly again.
#define MAX_SILENCE (3 * NSEC)
// Together with a port, in the keys of `origins` and `askers`.
#define PORT_IPV6 0x10000
#define PORT_TCP 0x20000

// Per program and second. The service does not need to hear of every packet.
#define MAX_REFUSALS 20

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; __u32 i_generation; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct kernfs_node { __u64 id; } __attribute__((preserve_access_index));
struct cgroup { struct kernfs_node *kn; } __attribute__((preserve_access_index));
struct css_set { struct cgroup *dfl_cgrp; } __attribute__((preserve_access_index));
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
struct nsproxy { struct net *net_ns; } __attribute__((preserve_access_index));
struct task_struct {
	struct mm_struct *mm; struct css_set *cgroups; struct nsproxy *nsproxy;
} __attribute__((preserve_access_index));
struct sock;
struct socket { struct sock *sk; } __attribute__((preserve_access_index));

// The generation tells a new file apart from a deleted one whose inode number was reused.
struct app { __u64 ino; __u32 dev; __u32 gen; };
// The control group tells services and containers apart. `netns` is the network the socket was
// opened in.
struct owner { struct app app; __u32 opened; __u32 uid; __u64 cgroup; __u32 pid; __u32 netns; };
// Rates are bytes per second; 0 means unlimited. Executables with the same bucket share a limit.
// `exempt` keeps an executable out of the limit of the whole computer.
struct rule {
	__u64 rx_rate, tx_rate; __u32 rx_bucket, tx_bucket;
	__u8 block_in, block_out, exempt, pad[5];
};
struct bucket { struct bpf_spin_lock lock; __u32 pad; __u64 due; };
// The limit of the whole computer. `netns` is the network of the host.
struct computer { __u64 rx_rate, tx_rate; __u32 netns; __u32 pad; };
struct computer_bucket { struct bpf_spin_lock lock; __u32 pad; __u64 due, reserve; };
// `port` is the one that says what the connection is for: the other computer's when this one
// connected, and this computer's when it was contacted.
struct flow {
	struct app app; __u8 remote[16]; __u16 port; __u8 proto; __u8 family; __u32 uid;
	__u64 cgroup; __u32 pid; __u32 incoming;
};
struct bytes { __u64 rx, tx; };
// `netns` is the network of the host, `vpn` the interface of the VPN or 0 while it is down, and
// `ranges` the set in the map `ranges` that is in use.
struct protection { __u32 netns, vpn, features, ranges; };
// The key of an LPM trie. All of `set` always has to match. IPv4 is written as ::ffff:a.b.c.d.
struct range { __u32 prefixlen, set, address[4]; };
// The other side of a packet, or of a connection that somebody wants to open.
struct target { struct range range; __u32 pid; __u16 port; __u8 proto, local, outgoing, pad[3]; };
struct refusal { struct app app; __u32 address[4]; __u32 pid, why; __u16 port; __u8 proto, pad[5]; };
struct burst { __u64 start, count; };
// `beat` is the time of the last sign of life of the DNS forwarder, 0 while it is not in use. `netns`
// is the network of the host, and `pid` the service, or 0 before the first use.
struct forwarder { __u64 beat; __u32 netns, pid; };
// Where the forwarder waits for the questions to one DNS server, on 127.0.0.1 or ::1.
struct listener { __u16 udp, tcp; };
struct app_event { struct app app; __u32 pid; char comm[16]; __u32 pad; };
struct dns_event { __u32 len; __u8 data[DNS_MAX]; };

// The service writes these byte by byte, in enforce.rs and capture.rs.
_Static_assert(sizeof(struct owner) == 40, "struct owner");
_Static_assert(sizeof(struct rule) == 32, "struct rule");
_Static_assert(sizeof(struct computer) == 24, "struct computer");
_Static_assert(sizeof(struct protection) == 16, "struct protection");
_Static_assert(sizeof(struct range) == 24, "struct range");
_Static_assert(sizeof(struct refusal) == 48, "struct refusal");
_Static_assert(sizeof(struct forwarder) == 16, "struct forwarder");
_Static_assert(sizeof(struct listener) == 4, "struct listener");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct owner);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct flow);
	__type(value, struct bytes);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct app);
	__type(value, struct rule);
} rules SEC(".maps");

// Key: bucket number * 2, plus 1 for uploads. The kernel does not allow spin locks in LRU maps.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct bucket);
} buckets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct computer);
} computer SEC(".maps");

// 0 is for downloads, 1 for uploads.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct computer_bucket);
} computer_buckets SEC(".maps");

// Interfaces of the host whose packets a VPN program sends on in packets of its own.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u8);
} tunnels SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct protection);
} protection SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct app);
	__type(value, __u8);
} programs SEC(".maps");

// Blocked countries. The service loads a new set next to the old one and then switches.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 2000000);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct range);
	__type(value, __u8);
} ranges SEC(".maps");

// The DNS servers of this computer, and its own addresses.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32[4]);
	__type(value, __u8);
} addresses SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct app);
	__type(value, struct burst);
} told SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} refusals SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct forwarder);
} forwarder SEC(".maps");

// By the address of the DNS server, IPv4 as ::ffff:a.b.c.d.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32[4]);
	__type(value, struct listener);
} listeners SEC(".maps");

// The DNS server that a port of the forwarder stands for.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u32[4]);
} origins SEC(".maps");

// Who asks the forwarder, by the port of the program. The forwarder asks in its name.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct owner);
} askers SEC(".maps");

// When the service was told about a DNS server that it has no listener for.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32[4]);
	__type(value, __u64);
} missing SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} servers SEC(".maps");

// Executables already announced to the service.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct app);
	__type(value, __u8);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} app_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} dns_events SEC(".maps");

// Identifies the running program, and tells the service about it the first time.
static __always_inline int current_app(struct app *app)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
	struct app_event *event;
	__u8 one = 1;

	if (!inode)
		return 0;
	app->ino = BPF_CORE_READ(inode, i_ino);
	app->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	app->gen = BPF_CORE_READ(inode, i_generation);
	if (bpf_map_lookup_elem(&seen, app))
		return 1;
	event = bpf_ringbuf_reserve(&app_events, sizeof(*event), 0);
	if (!event)
		return 1;
	event->app = *app;
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->pad = 0;
	bpf_get_current_comm(event->comm, sizeof(event->comm));
	bpf_map_update_elem(&seen, app, &one, BPF_ANY);
	bpf_ringbuf_submit(event, 0);
	return 1;
}

static __always_inline void set_owner(struct owner *owner, struct app *app)
{
	struct task_struct *task = (void *)bpf_get_current_task();

	owner->app = *app;
	owner->uid = bpf_get_current_uid_gid();
	owner->pid = bpf_get_current_pid_tgid() >> 32;
	owner->cgroup = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	// A socket stays in its network, whoever uses it later.
	if (!owner->netns)
		owner->netns = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
}

SEC("cgroup/sock_create")
int tag_socket(struct bpf_sock *ctx)
{
	struct owner *owner;
	struct app app = {};

	if (!current_app(&app))
		return 1;
	owner = bpf_sk_storage_get(&owners, ctx, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (owner) {
		set_owner(owner, &app);
		owner->opened = UNKNOWN;
	}
	return 1;
}

// An accepted connection starts with the tag of whoever opened the listening socket. That can be
// another program: systemd opens port 22 and hands it to sshd. Credit the one that accepts, also
// for what arrives on the listening socket from now on.
// Optional, because some kernels do not support this kind of program.
SEC("fexit/inet_accept")
int on_accept(__u64 *ctx)
{
	struct socket *listening = (void *)ctx[0], *accepted = (void *)ctx[1];
	struct sock *sk = accepted->sk;
	struct owner *owner;
	struct app app = {};

	if (!sk || !current_app(&app))
		return 0;
	owner = bpf_sk_storage_get(&owners, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (owner)
		set_owner(owner, &app);
	sk = listening->sk;
	if (!sk)
		return 0;
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (owner)
		set_owner(owner, &app);
	return 0;
}

// Multipath TCP, which Go servers use by default, sends through a TCP socket that the kernel makes
// itself, without calling tag_socket. This runs while that socket is set up for the program.
// Optional, like on_accept.
SEC("fexit/subflow_ulp_init")
int on_mptcp(__u64 *ctx)
{
	struct sock *sk = (void *)ctx[0];
	struct owner *owner;
	struct app app = {};

	if (!sk || !current_app(&app))
		return 0;
	owner = bpf_sk_storage_get(&owners, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (owner)
		set_owner(owner, &app);
	return 0;
}

static __always_inline void copy_dns(struct __sk_buff *skb, __u32 offset)
{
	struct dns_event *event;
	__u32 len = skb->len;

	if (len <= offset + 12)
		return;
	len -= offset;
	event = bpf_ringbuf_reserve(&dns_events, sizeof(*event), 0);
	if (!event)
		return;
	if (len > DNS_MAX - 1)
		len = DNS_MAX - 1;
	barrier_var(len);
	len &= DNS_MAX - 1;
	if (len == 0 || bpf_skb_load_bytes(skb, offset, event->data, len)) {
		bpf_ringbuf_discard(event, 0);
		return;
	}
	event->len = len;
	bpf_ringbuf_submit(event, 0);
}

static __always_inline struct bucket *find_bucket(__u32 number, int egress)
{
	__u64 key = (__u64)number * 2 + (egress ? 1 : 0);
	struct bucket fresh = {}, *b = bpf_map_lookup_elem(&buckets, &key);

	if (b)
		return b;
	bpf_map_update_elem(&buckets, &key, &fresh, BPF_NOEXIST);
	return bpf_map_lookup_elem(&buckets, &key);
}

// How far a bucket may fall behind, in nanoseconds: the time of half a second of data, or longer
// at low rates.
static __always_inline __u64 slack_of(__u64 rate)
{
	__u64 burst = rate / 2;

	if (burst < MIN_BURST)
		burst = MIN_BURST;
	return burst * NSEC / rate;
}

// A bucket is a clock that runs ahead by the time each packet costs at the allowed rate. Falling
// half a second behind lets TCP catch up after it backs off, so the average reaches the limit.
static __always_inline int over_limit(struct bucket *b, __u64 cost, __u64 slack)
{
	__u64 now = bpf_ktime_get_ns(), floor = now > slack ? now - slack : 0, next;
	int over;

	bpf_spin_lock(&b->lock);
	next = (b->due > floor ? b->due : floor) + cost;
	over = next > now;
	if (!over)
		b->due = next;
	bpf_spin_unlock(&b->lock);
	return over;
}

// For a packet that was dropped after all.
static __always_inline void give_back(struct bucket *b, __u64 cost)
{
	bpf_spin_lock(&b->lock);
	if (b->due > cost)
		b->due -= cost;
	bpf_spin_unlock(&b->lock);
}

// Small packets always pass and are charged, so they can put the bucket into debt. When they alone
// need more than the limit, as the acknowledgements of a fast download can, larger packets would
// never pass again. `reserve` lets those have a quarter of the rate. They are charged in full, so
// the total stays at the limit whenever that is possible.
static __always_inline int over_computer_limit(struct __sk_buff *skb, struct owner *owner, int egress)
{
	__u32 zero = 0, direction = egress ? 1 : 0, ifindex = skb->ifindex, len = skb->len;
	__u64 rate, cost, slack, now, floor, next, reserve;
	struct computer *limit = bpf_map_lookup_elem(&computer, &zero);
	struct computer_bucket *b;
	int over;

	if (!limit)
		return 0;
	rate = egress ? limit->tx_rate : limit->rx_rate;
	if (!rate)
		return 0;
	// The number of an interface only means something in its own network.
	if (owner->netns == limit->netns && bpf_map_lookup_elem(&tunnels, &ifindex))
		return 0;
	b = bpf_map_lookup_elem(&computer_buckets, &direction);
	if (!b)
		return 0;
	cost = len * NSEC / rate;
	slack = slack_of(rate);
	now = bpf_ktime_get_ns();
	floor = now > slack ? now - slack : 0;
	bpf_spin_lock(&b->lock);
	next = (b->due > floor ? b->due : floor) + cost;
	over = 0;
	if (next > now && len > SMALL_PACKET) {
		reserve = (b->reserve > floor ? b->reserve : floor) + cost * 4;
		over = reserve > now;
		if (!over)
			b->reserve = reserve;
	}
	if (!over)
		b->due = next < now + slack ? next : now + slack;
	bpf_spin_unlock(&b->lock);
	return over;
}

// The local network, as in `is_local_or_lan_ip` of the service.
static __always_inline int is_local(const void *remote, int family)
{
	__u32 a[4], ip;

	__builtin_memcpy(a, remote, sizeof(a));
	ip = bpf_ntohl(a[0]);
	if (family == 6) {
		if ((ip >> 24) == 0xff || (ip & 0xfe000000) == 0xfc000000 || (ip & 0xffc00000) == 0xfe800000)
			return 1;
		if (a[0] || a[1])
			return 0;
		ip = bpf_ntohl(a[3]);
		if (!a[2])
			return ip <= 1;
		if (a[2] != bpf_htonl(0xffff))
			return 0;
	}
	return (ip >> 24) == 10 || (ip >> 24) == 127 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 ||
	       (ip >> 16) == 0xa9fe || (ip >> 28) == 0xe || ip == 0xffffffff || !ip;
}

static __always_inline int is_dhcp(__u16 port)
{
	return port == 67 || port == 68 || port == 546 || port == 547;
}

// Returns the program's verdict: 1 allows, 0 drops, 2 drops and tells TCP to slow down.
// `internet` is true for packets that the limit of the whole computer is about.
static __always_inline int allowed(struct __sk_buff *skb, __u32 state, struct owner *owner,
				   int egress, int tcp, int internet)
{
	int incoming = owner->opened == INCOMING;
	struct bucket *bucket = 0;
	__u64 rate, cost = 0;
	struct rule *rule;

	if (owner->opened == UNKNOWN) {
		if (tcp && !(egress && state == BPF_TCP_SYN_SENT))
			incoming = 1;
		else if (egress)
			owner->opened = OUTGOING;
		else
			incoming = 1;
	}
	if (skb->ifindex != LOOPBACK_IFINDEX) {
		rule = bpf_map_lookup_elem(&rules, &owner->app);
		if (rule) {
			if (incoming ? rule->block_in : rule->block_out)
				return 0;
			rate = egress ? rule->tx_rate : rule->rx_rate;
			if (rate) {
				cost = skb->len * NSEC / rate;
				bucket = find_bucket(egress ? rule->tx_bucket : rule->rx_bucket, egress);
				if (bucket && over_limit(bucket, cost, slack_of(rate)))
					return egress ? 2 : 0;
			}
			if (rule->exempt)
				internet = 0;
		}
		if (internet && over_computer_limit(skb, owner, egress)) {
			// Otherwise an app near its own limit pays for packets that never arrive.
			if (bucket)
				give_back(bucket, cost);
			return egress ? 2 : 0;
		}
	}
	// UDP has no connections: the first packet that gets through decides.
	if (!tcp && !egress && owner->opened == UNKNOWN)
		owner->opened = INCOMING;
	return 1;
}

// Tells the service that something was refused. Always returns 1.
static __always_inline int tell(struct app *app, struct target *to, __u32 why)
{
	__u64 now = bpf_ktime_get_ns();
	struct burst *burst = bpf_map_lookup_elem(&told, app);
	struct refusal *refusal;

	if (!burst) {
		struct burst fresh = { .start = now, .count = 1 };

		bpf_map_update_elem(&told, app, &fresh, BPF_ANY);
	} else if (now - burst->start > NSEC) {
		burst->start = now;
		burst->count = 1;
	} else if (burst->count >= MAX_REFUSALS) {
		return 1;
	} else {
		burst->count++;
	}
	refusal = bpf_ringbuf_reserve(&refusals, sizeof(*refusal), 0);
	if (!refusal)
		return 1;
	__builtin_memset(refusal, 0, sizeof(*refusal));
	refusal->app = *app;
	__builtin_memcpy(refusal->address, to->range.address, sizeof(refusal->address));
	refusal->pid = to->pid;
	refusal->why = why;
	refusal->port = to->port;
	refusal->proto = to->proto;
	bpf_ringbuf_submit(refusal, 0);
	return 1;
}

// Whether blocked countries, the question about new programs, or the VPN guard stop this.
// `ifindex` is 0 while a connection is being opened, because its way out is not known yet.
// Not inlined, to keep the stack of `count` small.
static __noinline int refused(struct app *app, __u32 netns, struct target *to,
			      struct protection *set, __u32 ifindex)
{
	__u8 *known = bpf_map_lookup_elem(&programs, app), *address;
	__u32 program = known ? *known : 0, features = set->features, vpn = set->vpn;
	// Programs in containers have a network of their own. DNS is plain or over TLS.
	int on_host = netns == set->netns, dns = to->port == 53 || to->port == 853, passes;

	if (program & ALWAYS_FREE)
		return 0;
	address = bpf_map_lookup_elem(&addresses, to->range.address);
	if (address && *address == OWN_ADDRESS)
		return 0;
	if ((features & VPN_GUARD) && on_host && !(program & VPN_PROGRAM) &&
	    (!vpn || (ifindex && ifindex != vpn))) {
		// Until the VPN is up, its server has to be found. After that, no question may leave
		// outside of it, also not through a router in the local network.
		if (dns)
			passes = !vpn && address;
		else
			passes = to->local && (features & GUARD_LAN);
		if (!passes)
			return tell(app, to, VPN_GUARD);
	}
	if (to->local)
		return 0;
	if ((features & COUNTRIES) && !(program & ANY_COUNTRY) && !address) {
		to->range.prefixlen = 160;
		to->range.set = set->ranges;
		if (bpf_map_lookup_elem(&ranges, &to->range))
			return tell(app, to, COUNTRIES);
	}
	// A new program may look up names, so that the question can say where it wants to go.
	if ((features & ASK) && on_host && to->outgoing && !(program & MAY_CONNECT) && !(dns && address))
		return tell(app, to, ASK);
	return 0;
}

static __always_inline int is_loopback_address(const __u32 *a)
{
	if (a[0] || a[1])
		return 0;
	if (a[2] == bpf_htonl(0xffff))
		return (bpf_ntohl(a[3]) >> 24) == 127;
	return !a[2] && a[3] == bpf_htonl(1);
}

static __always_inline int is_loopback(struct target *to)
{
	return is_loopback_address(to->range.address);
}

// Makes a program that is not allowed fail at once instead of waiting for a timeout.
static __always_inline int may_connect(struct bpf_sock_addr *ctx, struct target *to)
{
	struct bpf_sock *sk = ctx->sk;
	struct owner *owner;
	struct protection *set;
	struct app app = {};
	__u32 zero = 0, netns;

	if (is_loopback(to))
		return 1;
	set = bpf_map_lookup_elem(&protection, &zero);
	to->port = bpf_ntohs(ctx->user_port);
	// Port 0 is how programs ask which address they would use. Nothing is sent.
	if (!set || !set->features || !to->port)
		return 1;
	to->proto = ctx->protocol;
	to->local = is_local(to->range.address, 6);
	if (to->proto == IPPROTO_UDP && is_dhcp(to->port))
		return 1;
	to->outgoing = 1;
	to->pid = bpf_get_current_pid_tgid() >> 32;
	owner = sk ? bpf_sk_storage_get(&owners, sk, 0, 0) : 0;
	if (owner) {
		netns = owner->netns;
		// A server that answers.
		if (owner->opened == INCOMING)
			to->outgoing = 0;
	} else {
		struct task_struct *task = (void *)bpf_get_current_task();

		netns = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
	}
	if (current_app(&app) && refused(&app, netns, to, set, 0))
		return 0;
	// The packets count for the program that opened the socket, which can be another one.
	// It is also how the DNS forwarder asks for a program.
	if (owner && (owner->app.ino != app.ino || owner->app.dev != app.dev || owner->app.gen != app.gen)) {
		to->pid = owner->pid;
		if (refused(&owner->app, netns, to, set, 0))
			return 0;
	}
	return 1;
}

static __always_inline int is_blocked(struct bpf_sock_addr *ctx, struct target *to)
{
	struct bpf_sock *sk = ctx->sk;
	struct owner *owner;
	struct rule *rule;

	if (!sk || is_loopback(to))
		return 0;
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!owner)
		return 0;
	rule = bpf_map_lookup_elem(&rules, &owner->app);
	return rule && rule->block_out;
}

static __always_inline void set_ipv4(struct target *to, __u32 address)
{
	to->range.address[2] = bpf_htonl(0xffff);
	to->range.address[3] = address;
}

static __always_inline void set_ipv6(struct target *to, struct bpf_sock_addr *ctx)
{
	to->range.address[0] = ctx->user_ip6[0];
	to->range.address[1] = ctx->user_ip6[1];
	to->range.address[2] = ctx->user_ip6[2];
	to->range.address[3] = ctx->user_ip6[3];
}

// The DNS server that this port of the forwarder stands for, or 0 for every other port. In another
// network the same port belongs to somebody else.
static __always_inline __u32 *origin_of(struct owner *owner, __u32 key)
{
	__u32 zero = 0;
	struct forwarder *f = bpf_map_lookup_elem(&forwarder, &zero);

	if (!owner || !f || !f->pid || f->netns != owner->netns)
		return 0;
	return bpf_map_lookup_elem(&origins, &key);
}

// The port of the forwarder that a question goes to instead of the DNS server, or 0 to leave it as it
// is. That is also what happens in every doubtful case. Call it only for what may connect.
static __always_inline __u16 forward(struct bpf_sock_addr *ctx, struct target *to)
{
	struct bpf_sock *sk = ctx->sk;
	__u32 zero = 0, protocol = ctx->protocol, *server;
	struct listener *listener;
	struct forwarder *f;
	struct owner *owner;
	__u64 now, beat, *told_at;

	if (!sk || bpf_ntohs(ctx->user_port) != DNS_PORT)
		return 0;
	if (protocol != IPPROTO_UDP && protocol != IPPROTO_TCP)
		return 0;
	f = bpf_map_lookup_elem(&forwarder, &zero);
	if (!f)
		return 0;
	beat = f->beat;
	now = bpf_ktime_get_ns();
	if (!beat || now > beat + MAX_SILENCE)
		return 0;
	// The service itself asks the real servers.
	if (bpf_get_current_pid_tgid() >> 32 == f->pid)
		return 0;
	// A socket that is tied to an interface or a route cannot reach this computer. One on port 53 is
	// that of a DNS server, which may be answering.
	if (sk->bound_dev_if || sk->mark || sk->src_port == DNS_PORT)
		return 0;
	// Without an owner the forwarder could not ask in the name of the program.
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!owner || owner->netns != f->netns)
		return 0;
	listener = bpf_map_lookup_elem(&listeners, to->range.address);
	if (listener)
		return protocol == IPPROTO_UDP ? listener->udp : listener->tcp;
	told_at = bpf_map_lookup_elem(&missing, to->range.address);
	if (told_at && now - *told_at < 10 * NSEC)
		return 0;
	bpf_map_update_elem(&missing, to->range.address, &now, BPF_ANY);
	server = bpf_ringbuf_reserve(&servers, 16, 0);
	if (!server)
		return 0;
	server[0] = to->range.address[0];
	server[1] = to->range.address[1];
	server[2] = to->range.address[2];
	server[3] = to->range.address[3];
	bpf_ringbuf_submit(server, 0);
	return 0;
}

// `source` is the address that the program chose for itself. From one in another network there is no
// way to 127.0.0.1.
static __always_inline void forward4(struct bpf_sock_addr *ctx, struct target *to, __u32 source)
{
	__u16 port;

	if (source && (bpf_ntohl(source) >> 24) != 127)
		return;
	port = forward(ctx, to);
	if (!port)
		return;
	ctx->user_ip4 = bpf_htonl(INADDR_LOOPBACK);
	ctx->user_port = bpf_htons(port);
}

static __always_inline void forward6(struct bpf_sock_addr *ctx, struct target *to, __u32 *source)
{
	__u32 *a = to->range.address;
	int mapped = !a[0] && !a[1] && a[2] == bpf_htonl(0xffff);
	__u16 port;

	// The interface that belongs to a link-local address is not known here.
	if ((bpf_ntohl(a[0]) & 0xffc00000) == 0xfe800000)
		return;
	if (source[0] || source[1])
		return;
	if (source[2] ? source[2] != bpf_htonl(0xffff) || (source[3] && (bpf_ntohl(source[3]) >> 24) != 127)
		      : source[3] && source[3] != bpf_htonl(1))
		return;
	port = forward(ctx, to);
	if (!port)
		return;
	ctx->user_ip6[0] = 0;
	ctx->user_ip6[1] = 0;
	ctx->user_ip6[2] = mapped ? bpf_htonl(0xffff) : 0;
	ctx->user_ip6[3] = mapped ? bpf_htonl(INADDR_LOOPBACK) : bpf_htonl(1);
	ctx->user_port = bpf_htons(port);
}

// `sites` is known when this is compiled. The programs called plain_... are the same ones without the
// DNS forwarder, for a kernel that does not accept it. Only one of the two is loaded.
static __always_inline int connect4(struct bpf_sock_addr *ctx, int sites)
{
	struct target to = {};

	set_ipv4(&to, ctx->user_ip4);
	if (is_blocked(ctx, &to) || !may_connect(ctx, &to))
		return 0;
	if (sites && ctx->sk)
		forward4(ctx, &to, ctx->sk->src_ip4);
	return 1;
}

static __always_inline int connect6(struct bpf_sock_addr *ctx, int sites)
{
	struct bpf_sock *sk = ctx->sk;
	struct target to = {};

	set_ipv6(&to, ctx);
	if (is_blocked(ctx, &to) || !may_connect(ctx, &to))
		return 0;
	if (sites && sk) {
		__u32 source[4] = { sk->src_ip6[0], sk->src_ip6[1], sk->src_ip6[2], sk->src_ip6[3] };

		forward6(ctx, &to, source);
	}
	return 1;
}

// UDP that is sent without connecting first. Blocked programs are stopped at their packets, which
// must not take the way through the forwarder.
static __always_inline int sendmsg4(struct bpf_sock_addr *ctx, int sites)
{
	struct target to = {};

	set_ipv4(&to, ctx->user_ip4);
	if (!may_connect(ctx, &to))
		return 0;
	if (sites && !is_blocked(ctx, &to))
		forward4(ctx, &to, ctx->msg_src_ip4);
	return 1;
}

static __always_inline int sendmsg6(struct bpf_sock_addr *ctx, int sites)
{
	struct target to = {};

	set_ipv6(&to, ctx);
	if (!may_connect(ctx, &to))
		return 0;
	if (sites && !is_blocked(ctx, &to)) {
		__u32 source[4] = { ctx->msg_src_ip6[0], ctx->msg_src_ip6[1], ctx->msg_src_ip6[2], ctx->msg_src_ip6[3] };

		forward6(ctx, &to, source);
	}
	return 1;
}

SEC("cgroup/connect4")
int on_connect4(struct bpf_sock_addr *ctx) { return connect4(ctx, 1); }

SEC("cgroup/connect4")
int plain_connect4(struct bpf_sock_addr *ctx) { return connect4(ctx, 0); }

SEC("cgroup/connect6")
int on_connect6(struct bpf_sock_addr *ctx) { return connect6(ctx, 1); }

SEC("cgroup/connect6")
int plain_connect6(struct bpf_sock_addr *ctx) { return connect6(ctx, 0); }

SEC("cgroup/sendmsg4")
int on_sendmsg4(struct bpf_sock_addr *ctx) { return sendmsg4(ctx, 1); }

SEC("cgroup/sendmsg4")
int plain_sendmsg4(struct bpf_sock_addr *ctx) { return sendmsg4(ctx, 0); }

SEC("cgroup/sendmsg6")
int on_sendmsg6(struct bpf_sock_addr *ctx) { return sendmsg6(ctx, 1); }

SEC("cgroup/sendmsg6")
int plain_sendmsg6(struct bpf_sock_addr *ctx) { return sendmsg6(ctx, 0); }

// Programs check that an answer comes from the DNS server that they asked. The kernel only accepts
// these two when they always return 1.
SEC("cgroup/recvmsg4")
int on_recvmsg4(struct bpf_sock_addr *ctx)
{
	struct bpf_sock *sk = ctx->sk;
	__u32 *server;

	if (!sk || ctx->user_ip4 != bpf_htonl(INADDR_LOOPBACK))
		return 1;
	server = origin_of(bpf_sk_storage_get(&owners, sk, 0, 0), bpf_ntohs(ctx->user_port));
	if (!server)
		return 1;
	ctx->user_ip4 = server[3];
	ctx->user_port = bpf_htons(DNS_PORT);
	return 1;
}

SEC("cgroup/recvmsg6")
int on_recvmsg6(struct bpf_sock_addr *ctx)
{
	struct bpf_sock *sk = ctx->sk;
	__u32 *server, port, third = ctx->user_ip6[2], last = ctx->user_ip6[3];

	if (!sk || ctx->user_ip6[0] || ctx->user_ip6[1])
		return 1;
	port = bpf_ntohs(ctx->user_port);
	if (!third && last == bpf_htonl(1))
		port |= PORT_IPV6;
	else if (third != bpf_htonl(0xffff) || last != bpf_htonl(INADDR_LOOPBACK))
		return 1;
	server = origin_of(bpf_sk_storage_get(&owners, sk, 0, 0), port);
	if (!server)
		return 1;
	ctx->user_ip6[0] = server[0];
	ctx->user_ip6[1] = server[1];
	ctx->user_ip6[2] = server[2];
	ctx->user_ip6[3] = server[3];
	ctx->user_port = bpf_htons(DNS_PORT);
	return 1;
}

// Whether a packet inside this computer goes to 127.0.0.1 or ::1, where the forwarder is.
static __always_inline int is_first_loopback(const void *remote, int family)
{
	__u32 a[4];

	__builtin_memcpy(a, remote, sizeof(a));
	if (family == 4)
		return a[0] == bpf_htonl(INADDR_LOOPBACK);
	return !a[0] && !a[1] && !a[2] && a[3] == bpf_htonl(1);
}

static __always_inline int count(struct __sk_buff *skb, int egress, int sites)
{
	struct bpf_sock *sk = skb->sk;
	struct bytes fresh = {}, *total;
	struct flow flow = {};
	struct owner *owner;
	__u32 zero = 0, offset, *origin = 0, port_kind;
	__u16 ports[2] = {}, local, remote;
	int first_fragment = 1, tcp, udp, near, dhcp, verdict;
	struct protection *set;
	__u64 *missed;

	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!owner)
		return 1;
	flow.app = owner->app;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return 1;
		flow.family = 4;
		flow.proto = ip.protocol;
		__builtin_memcpy(flow.remote, egress ? &ip.daddr : &ip.saddr, 4);
		offset = ip.ihl * 4;
		first_fragment = !(ip.frag_off & bpf_htons(0x1fff));
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return 1;
		flow.family = 6;
		flow.proto = ip.nexthdr;
		if (egress)
			__builtin_memcpy(flow.remote, &ip.daddr, 16);
		else
			__builtin_memcpy(flow.remote, &ip.saddr, 16);
		offset = sizeof(ip);
	} else {
		return 1;
	}
	tcp = flow.proto == IPPROTO_TCP;
	udp = flow.proto == IPPROTO_UDP;
	if (first_fragment && (tcp || udp))
		bpf_skb_load_bytes(skb, offset, ports, sizeof(ports));
	local = bpf_ntohs(egress ? ports[0] : ports[1]);
	remote = bpf_ntohs(egress ? ports[1] : ports[0]);
	near = is_local(flow.remote, flow.family);
	dhcp = udp && is_dhcp(local) && is_dhcp(remote);

	port_kind = (flow.family == 6 ? PORT_IPV6 : 0) | (tcp ? PORT_TCP : 0);
	if (sites && skb->ifindex == LOOPBACK_IFINDEX && (tcp || udp) && is_first_loopback(flow.remote, flow.family))
		origin = origin_of(owner, port_kind | remote);
	if (origin) {
		// The question is counted when the forwarder sends it on, as if the program did that.
		if (!egress)
			return 1;
		if (owner->opened == UNKNOWN)
			owner->opened = OUTGOING;
	}
	// A socket that was connected before a change still has to follow the rules for the DNS server.
	if (origin && !is_loopback_address(origin)) {
		struct rule *rule = bpf_map_lookup_elem(&rules, &owner->app);

		if (rule && rule->block_out)
			return 0;
	}
	set = bpf_map_lookup_elem(&protection, &zero);
	if (set && set->features && !dhcp &&
	    (origin ? !is_loopback_address(origin) : skb->ifindex != LOOPBACK_IFINDEX) &&
	    flow.proto != IPPROTO_ESP && flow.proto != IPPROTO_AH) {
		struct target to = {};

		if (origin) {
			to.range.address[0] = origin[0];
			to.range.address[1] = origin[1];
			to.range.address[2] = origin[2];
			to.range.address[3] = origin[3];
		} else if (flow.family == 6) {
			__builtin_memcpy(to.range.address, flow.remote, 16);
		} else {
			to.range.address[2] = bpf_htonl(0xffff);
			__builtin_memcpy(&to.range.address[3], flow.remote, 4);
		}
		to.pid = owner->pid;
		to.port = origin ? DNS_PORT : remote;
		to.proto = flow.proto;
		to.local = origin ? is_local(to.range.address, 6) : near;
		if (owner->opened == UNKNOWN || !(tcp || udp))
			to.outgoing = egress && (!tcp || sk->state == BPF_TCP_SYN_SENT);
		else
			to.outgoing = owner->opened == OUTGOING;
		// Which way the question leaves shows when the forwarder sends it.
		if (refused(&owner->app, owner->netns, &to, set, origin ? 0 : skb->ifindex))
			return 0;
	}
	if (origin) {
		__u32 asker = port_kind | local;

		if (udp || sk->state == BPF_TCP_SYN_SENT)
			bpf_map_update_elem(&askers, &asker, owner, BPF_ANY);
		return 1;
	}
	if (!tcp && !udp)
		return 1;
	if (!egress && udp && remote == 53)
		copy_dns(skb, offset + 8);

	verdict = allowed(skb, sk->state, owner, egress, tcp, !near && local != 53 && remote != 53 && !dhcp);
	if (verdict != 1)
		return verdict;
	flow.incoming = owner->opened != OUTGOING;
	flow.port = flow.incoming ? local : remote;
	flow.uid = owner->uid;
	flow.pid = owner->pid;
	flow.cgroup = owner->cgroup;

	total = bpf_map_lookup_elem(&flows, &flow);
	if (!total) {
		bpf_map_update_elem(&flows, &flow, &fresh, BPF_NOEXIST);
		total = bpf_map_lookup_elem(&flows, &flow);
		if (!total) {
			missed = bpf_map_lookup_elem(&lost, &zero);
			if (missed)
				__sync_fetch_and_add(missed, 1);
			return 1;
		}
	}
	__sync_fetch_and_add(egress ? &total->tx : &total->rx, skb->len);
	return 1;
}

SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb) { return count(skb, 0, 1); }

SEC("cgroup_skb/ingress")
int plain_ingress(struct __sk_buff *skb) { return count(skb, 0, 0); }

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb) { return count(skb, 1, 1); }

SEC("cgroup_skb/egress")
int plain_egress(struct __sk_buff *skb) { return count(skb, 1, 0); }

char LICENSE[] SEC("license") = "GPL";
