// SPDX-License-Identifier: GPL-3.0-or-later
// Prototype: count, block, and limit traffic per executable.
//
// Packets are handled outside the sending process, so each socket is tagged with its
// executable when the process creates it. Accepted connections inherit the tag (BPF_F_CLONE).
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define NSEC 1000000000ULL
#define BURST_BYTES (256 * 1024ULL)

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct task_struct { struct mm_struct *mm; } __attribute__((preserve_access_index));

struct app { __u64 ino; __u32 dev; __u32 pad; };
struct stats { __u64 rx, tx, dropped; };
struct rule { __u64 block, rx_rate, tx_rate; };
struct bucket_key { struct app app; __u64 egress; };
struct bucket { struct bpf_spin_lock lock; __u32 pad; __u64 due; };

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__type(key, int);
	__type(value, struct app);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct app);
	__type(value, struct stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct app);
	__type(value, struct rule);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2048);
	__type(key, struct bucket_key);
	__type(value, struct bucket);
} buckets SEC(".maps");

SEC("cgroup/sock_create")
int tag_socket(struct bpf_sock *ctx)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
	struct app *owner;

	if (!inode)
		return 1;
	owner = bpf_sk_storage_get(&owners, ctx, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (owner) {
		owner->ino = BPF_CORE_READ(inode, i_ino);
		owner->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	}
	return 1;
}

static __always_inline int over_limit(struct app *app, __u64 egress, __u64 len, __u64 rate)
{
	struct bucket_key key = { .app = *app, .egress = egress };
	struct bucket fresh = {}, *b;
	__u64 now = bpf_ktime_get_ns();
	__u64 cost = len * NSEC / rate, burst = BURST_BYTES * NSEC / rate;
	__u64 floor = now > burst ? now - burst : 0;
	__u64 next;
	int over;

	b = bpf_map_lookup_elem(&buckets, &key);
	if (!b) {
		bpf_map_update_elem(&buckets, &key, &fresh, BPF_NOEXIST);
		b = bpf_map_lookup_elem(&buckets, &key);
		if (!b)
			return 0;
	}
	bpf_spin_lock(&b->lock);
	next = (b->due > floor ? b->due : floor) + cost;
	over = next > now;
	if (!over)
		b->due = next;
	bpf_spin_unlock(&b->lock);
	return over;
}

static __always_inline int handle(struct __sk_buff *skb, __u64 egress)
{
	struct bpf_sock *sk = skb->sk;
	struct stats fresh = {}, *st;
	struct app *owner, app;
	struct rule *rule;
	__u64 rate, len = skb->len;

	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	owner = bpf_sk_storage_get(&owners, sk, 0, 0);
	if (!owner)
		return 1;
	app = *owner;

	st = bpf_map_lookup_elem(&stats, &app);
	if (!st) {
		bpf_map_update_elem(&stats, &app, &fresh, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&stats, &app);
		if (!st)
			return 1;
	}
	rule = bpf_map_lookup_elem(&rules, &app);
	if (rule) {
		if (rule->block) {
			__sync_fetch_and_add(&st->dropped, 1);
			return 0;
		}
		rate = egress ? rule->tx_rate : rule->rx_rate;
		if (rate && over_limit(&app, egress, len, rate)) {
			__sync_fetch_and_add(&st->dropped, 1);
			/* 2 = drop, and tell the sender's TCP stack to slow down. */
			return egress ? 2 : 0;
		}
	}
	if (egress)
		__sync_fetch_and_add(&st->tx, len);
	else
		__sync_fetch_and_add(&st->rx, len);
	return 1;
}

SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb) { return handle(skb, 0); }

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb) { return handle(skb, 1); }

char LICENSE[] SEC("license") = "GPL";
