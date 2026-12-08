#ifndef NET_DIAG_H
#define NET_DIAG_H

#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <linux/netdevice.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/inet_connection_sock.h>
#include <uapi/linux/inet_diag.h>

extern int (*orig_netlink_unicast)(struct sock *ssk, struct sk_buff *skb,
	u32 portid, int nonblock);

int hooked_netlink_unicast(struct sock *ssk, struct sk_buff *skb,
	u32 portid, int nonblock);

extern int (*orig_inet_sk_diag_fill)(struct sock *sk,
	struct inet_connection_sock *icsk,
	struct sk_buff *skb,
	struct netlink_callback *cb,
	const struct inet_diag_req_v2 *req,
	u16 nlmsg_flags,
	bool net_admin);

int hooked_inet_sk_diag_fill(struct sock *sk,
	struct inet_connection_sock *icsk,
	struct sk_buff *skb,
	struct netlink_callback *cb,
	const struct inet_diag_req_v2 *req,
	u16 nlmsg_flags,
	bool net_admin);

extern int (*orig_udp_sk_diag_fill)(struct sock *sk,
	struct sk_buff *skb,
	struct netlink_callback *cb,
	const struct inet_diag_req_v2 *r,
	u16 nlmsg_flags);

int hooked_udp_sk_diag_fill(struct sock *sk,
	struct sk_buff *skb,
	struct netlink_callback *cb,
	const struct inet_diag_req_v2 *r,
	u16 nlmsg_flags);

extern int (*orig_tpacket_rcv)(struct sk_buff *skb, struct net_device *dev,
	struct packet_type *pt, struct net_device *orig_dev);

int hooked_tpacket_rcv(struct sk_buff *skb, struct net_device *dev,
	struct packet_type *pt, struct net_device *orig_dev);

extern int (*orig_packet_rcv)(struct sk_buff *skb, struct net_device *dev,
	struct packet_type *pt, struct net_device *orig_dev);

int hooked_packet_rcv(struct sk_buff *skb, struct net_device *dev,
	struct packet_type *pt, struct net_device *orig_dev);

#endif
