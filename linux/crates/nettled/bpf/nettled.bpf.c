// SPDX-License-Identifier: GPL-3.0-or-later
// Counts traffic per executable and remote endpoint, and copies DNS answers to the service.
// Never drops or changes a packet: every program returns 1 (allow).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

#define DNS_MAX 1024

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; __u32 i_generation; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct task_struct { struct mm_struct *mm; } __attribute__((preserve_access_index));

// The generation tells a new file apart from a deleted one whose inode number was reused.
struct app { __u64 ino; __u32 dev; __u32 gen; };
struct flow { struct app app; __u8 remote[16]; __u16 port; __u8 proto; __u8 family; __u32 pad; };
struct bytes { __u64 rx, tx; };
struct app_event { struct app app; __u32 pid; char comm[16]; __u32 pad; };
struct dns_event { __u32 len; __u8 data[DNS_MAX]; };

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct app);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct flow);
	__type(value, struct bytes);
} flows SEC(".maps");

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

SEC("cgroup/sock_create")
int tag_socket(struct bpf_sock *ctx)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
	struct app *owner, app = {};
	struct app_event *event;
	__u8 one = 1;

	if (!inode)
		return 1;
	app.ino = BPF_CORE_READ(inode, i_ino);
	app.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	app.gen = BPF_CORE_READ(inode, i_generation);
	owner = bpf_sk_storage_get(&owners, ctx, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!owner)
		return 1;
	*owner = app;

	if (bpf_map_lookup_elem(&seen, &app))
		return 1;
	event = bpf_ringbuf_reserve(&app_events, sizeof(*event), 0);
	if (!event)
		return 1;
	event->app = app;
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->pad = 0;
	bpf_get_current_comm(event->comm, sizeof(event->comm));
	bpf_map_update_elem(&seen, &app, &one, BPF_ANY);
	bpf_ringbuf_submit(event, 0);
	return 1;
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

static __always_inline int count(struct __sk_buff *skb, int egress)
{
	struct bpf_sock *sk = skb->sk;
	struct bytes fresh = {}, *total;
	struct flow flow = {};
	struct app *owner;
	__u32 zero = 0, offset;
	__u16 ports[2] = {};
	int first_fragment = 1;
	__u64 *missed;

	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!owner)
		return 1;
	flow.app = *owner;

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
	if (flow.proto != IPPROTO_TCP && flow.proto != IPPROTO_UDP)
		return 1;
	if (first_fragment && !bpf_skb_load_bytes(skb, offset, ports, sizeof(ports)))
		flow.port = bpf_ntohs(egress ? ports[1] : ports[0]);
	if (!egress && flow.proto == IPPROTO_UDP && flow.port == 53)
		copy_dns(skb, offset + 8);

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
int on_ingress(struct __sk_buff *skb) { return count(skb, 0); }

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb) { return count(skb, 1); }

char LICENSE[] SEC("license") = "GPL";
