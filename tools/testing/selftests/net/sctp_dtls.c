// SPDX-License-Identifier: GPL-2.0

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/tls.h>
#include <linux/sctp.h>

static uint8_t sdk_keys_1[16 + 12 + 16] = {
	/* key */
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	/* iv */
	0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
	0x12, 0x34, 0x56, 0x78,
	/* sn_key */
	0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
	0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
};

static struct sctp_dtls_keys dtls_key_1 = {
	.sdk_cipher_suite = {0x13, 0x01},
	.sdk_epoch = 4,
	.sdk_restart = 0,
	.sdk_key_len = 16,
	.sdk_iv_len = 12,
	.sdk_sn_key_len = 16,
};

static struct sctp_dtls_keys_id dtls_key_id_1 = {
	.sdki_epoch = 4,
	.sdki_restart = 0,
};

static uint8_t sdk_keys_2[32 + 12 + 32] = {
	/* key */
	0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
	0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	/* iv */
	0xba, 0xad, 0xf0, 0x0d, 0xfe, 0xed, 0xfa, 0xce,
	0x11, 0x22, 0x33, 0x44,
	/* sn_key */
	0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
	0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
	0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
	0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xfa, 0xfb,
};

static struct sctp_dtls_keys dtls_key_2 = {
	.sdk_cipher_suite = {0x13, 0x03},
	.sdk_epoch = 5,
	.sdk_restart = 0,
	.sdk_key_len = 32,
	.sdk_iv_len = 12,
	.sdk_sn_key_len = 32,
};

static uint8_t sdk_keys_r[16 + 12 + 16] = {
	/* key */
	0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
	0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
	/* iv */
	0x13, 0x37, 0x42, 0x24, 0xbe, 0xad, 0xde, 0xad,
	0xfa, 0xce, 0xb0, 0x0c,
	/* sn_key */
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
};

static struct sctp_dtls_keys dtls_key_r = {
	.sdk_cipher_suite = {0x13, 0x04},
	.sdk_epoch = 3,
	.sdk_restart = 1,
	.sdk_key_len = 16,
	.sdk_iv_len = 12,
	.sdk_sn_key_len = 16,
};

static void set_addr(struct sockaddr_storage *ss, char *ip, char *port,
		     unsigned int *len)
{
	if (ss->ss_family == AF_INET) {
		struct sockaddr_in *a = (struct sockaddr_in *)ss;

		a->sin_addr.s_addr = inet_addr(ip);
		a->sin_port = htons(atoi(port));
		*len = sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;

		a->sin6_family = AF_INET6;
		inet_pton(AF_INET6, ip, &a->sin6_addr);
		a->sin6_port = htons(atoi(port));
		*len = sizeof(*a);
	}
}

static int set_local_config(int sk)
{
	struct sctp_dtls_config *p;
	uint8_t buf[20] = {};
	socklen_t len;

	len = sizeof(buf);
	p = (struct sctp_dtls_config *)buf;
	/* DTLS Chunk with Pre-shared cryptographic parameters. */
	p->sdc_kmids[0] = 0;
	p->sdc_flags = (SCTP_DTLS_CLIENT | SCTP_DTLS_SERVER |
			SCTP_DTLS_RESTART | SCTP_DTLS_REQUIRED);
	p->sdc_nr_kmids = 1;

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_LOCAL_CONFIG, p, len)) {
		printf("failed to setsockopt SCTP_DTLS_LOCAL_CONFIG\n");
		return -1;
	}
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_LOCAL_CONFIG, p, &len)) {
		printf("failed to getsockopt SCTP_DTLS_LOCAL_CONFIG\n");
		return -1;
	}
	printf("Local config nr_kmids %u flags 0x%x\n", p->sdc_nr_kmids,
	       p->sdc_flags);
	return 0;
}

static int set_replay_window(int sk)
{
	struct sctp_assoc_value v = {};
	socklen_t len;

	v.assoc_value = 64;
	len = sizeof(v);
	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_REPLAY_WINDOW, &v, len)) {
		printf("failed to setsockopt SCTP_DTLS_REPLAY_WINDOW\n");
		return -1;
	}
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_REPLAY_WINDOW, &v, &len)) {
		printf("failed to getsockopt SCTP_DTLS_REPLAY_WINDOW\n");
		return -1;
	}
	printf("Replay window %d\n", v.assoc_value);
	return 0;
}

static int get_chosen_config(int sk)
{
	struct sctp_dtls_config *p;
	uint8_t buf[128] = {};
	socklen_t len;

	len = sizeof(buf);
	p = (struct sctp_dtls_config *)buf;

	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_GET_CONFIG, p, &len)) {
		printf("failed to getsockopt SCTP_DTLS_GET_CONFIG\n");
		return -1;
	}

	if (p->sdc_flags & SCTP_DTLS_CLIENT)
		printf("This is CLIENT role\n");
	if (p->sdc_flags & SCTP_DTLS_SERVER)
		printf("This is SERVER role\n");
	return 0;
}

static int get_stats(int sk)
{
	struct sctp_dtls_stats s = {};
	socklen_t len;

	len = sizeof(s);
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_GET_STATS, &s, &len)) {
		printf("failed to getsockopt SCTP_DTLS_GET_STATS\n");
		return -1;
	}

	printf("STATS: drop %llu, fail %llu, recv %llu,  send %llu\n",
	       s.sds_dropped_unprotected, s.sds_aead_failures,
	       s.sds_recv_protected, s.sds_sent_protected);
	return 0;
}

static int get_km_params(int sk)
{
	struct sctp_dtls_kmp *p;
	uint8_t buf[128] = {};
	socklen_t len;

	len = sizeof(buf);
	p = (struct sctp_dtls_kmp *)buf;

	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_GET_LOCAL_KM_PARAM,
		       p, &len)) {
		printf("failed to getsockopt SCTP_DTLS_GET_LOCAL_KM_PARAM\n");
		return -1;
	}
	printf("Local km_param bytes %u\n", p->sdk_nr_bytes);
	len = sizeof(buf);
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_GET_PEER_KM_PARAM,
		       p, &len)) {
		printf("failed to getsockopt SCTP_DTLS_GET_PEER_KM_PARAM\n");
		return -1;
	}
	printf("Peer km_param bytes %u\n", p->sdk_nr_bytes);
	return 0;
}

static int set_send_keys_1(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_1, sizeof(dtls_key_1));
	memcpy(key + 1, sdk_keys_1, sizeof(sdk_keys_1));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_SET_SEND_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_1))) {
		printf("failed to setsockopt SCTP_DTLS_SET_SEND_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_recv_keys_1(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_1, sizeof(dtls_key_1));
	memcpy(key + 1, sdk_keys_1, sizeof(sdk_keys_1));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_ADD_RECV_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_1))) {
		printf("failed to setsockopt SCTP_DTLS_ADD_RECV_KEYS\n");
		return -1;
	}

	return 0;
}

static int del_recv_keys_1(int sk)
{
	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_DEL_RECV_KEYS,
		       &dtls_key_id_1, sizeof(dtls_key_id_1))) {
		printf("failed to setsockopt SCTP_DTLS_ADD_RECV_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_send_keys_2(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_2, sizeof(dtls_key_2));
	memcpy(key + 1, sdk_keys_2, sizeof(sdk_keys_2));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_SET_SEND_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_2))) {
		printf("failed to setsockopt SCTP_DTLS_SET_SEND_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_recv_keys_2(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_2, sizeof(dtls_key_2));
	memcpy(key + 1, sdk_keys_2, sizeof(sdk_keys_2));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_ADD_RECV_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_2))) {
		printf("failed to setsockopt SCTP_DTLS_ADD_RECV_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_send_keys_r(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_r, sizeof(dtls_key_r));
	memcpy(key + 1, sdk_keys_r, sizeof(sdk_keys_r));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_SET_SEND_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_r))) {
		printf("failed to setsockopt SCTP_DTLS_SET_SEND_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_recv_keys_r(int sk)
{
	struct sctp_dtls_keys *key;
	uint8_t buf[128] = {};

	key = (struct sctp_dtls_keys *)buf;
	memcpy(key, &dtls_key_r, sizeof(dtls_key_r));
	memcpy(key + 1, sdk_keys_r, sizeof(sdk_keys_r));

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_ADD_RECV_KEYS,
		       key, sizeof(*key) + sizeof(sdk_keys_r))) {
		printf("failed to setsockopt SCTP_DTLS_ADD_RECV_KEYS\n");
		return -1;
	}
	return 0;
}

static int set_restart_keys(int csk)
{
	if (set_send_keys_r(csk))
		return -1;
	if (set_recv_keys_r(csk))
		return -1;
	printf("Restart Keys Setting\n");
	return 0;
}

static int set_enforce_protection(int sk)
{
	struct sctp_assoc_value params = {};
	socklen_t len;

	len = sizeof(params);
	params.assoc_value = 1;
	if (setsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_ENFORCE_PROTECTION,
		       &params, len)) {
		printf("failed to setsockopt SCTP_DTLS_ENFORCE_PROTECTION\n");
		return -1;
	}
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_DTLS_ENFORCE_PROTECTION,
		       &params, &len)) {
		printf("failed to getsockopt SCTP_DTLS_GET_CONFIG\n");
		return -1;
	}
	printf("Enfore protection %u\n", params.assoc_value);

	return 0;
}

static int recv_with_flags(int csk, char *buf, unsigned int len, int *flags)
{
	struct msghdr msg;
	struct iovec iov;
	int ret;

	memset(&msg, 0, sizeof(msg));

	iov.iov_base = buf;
	iov.iov_len  = len;

	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	ret = recvmsg(csk, &msg, 0);
	if (ret < 0) {
		printf("failed to recv msg\n");
		return -1;
	}

	if (flags)
		*flags = msg.msg_flags;

	return ret;
}

static int subscribe_to_dtls_epoch_event(int sk)
{
	struct sctp_event_subscribe subscribe = {};
	socklen_t len;

	len = sizeof(subscribe);
	if (getsockopt(sk, IPPROTO_SCTP, SCTP_EVENTS, &subscribe, &len)) {
		printf("failed to getsockopt SCTP_EVENTS\n");
		return -1;
	}

	subscribe.sctp_dtls_new_epoch_event = 1;

	if (setsockopt(sk, IPPROTO_SCTP, SCTP_EVENTS, &subscribe,
		       sizeof(subscribe))) {
		printf("failed to setsockopt SCTP_EVENTS\n");
		return -1;
	}
	printf("Subscribed to SCTP_DTLS_NEW_EPOCH_EVENT\n");
	return 0;
}

static int test_recv_dtls_epoch_notification(int sk, __u64 expected_epoch)
{
	struct sctp_dtls_new_epoch_event *sdne;
	union sctp_notification *notif;
	struct msghdr msg;
	struct iovec iov;
	char buf[256];
	int ret;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = sizeof(buf);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	ret = recvmsg(sk, &msg, 0);
	if (ret < 0) {
		printf("failed to read notification\n");
		return -1;
	}
	if (!(msg.msg_flags & MSG_NOTIFICATION)) {
		printf("not a notification\n");
		return -1;
	}
	notif = (union sctp_notification *)buf;
	if (notif->sn_header.sn_type != SCTP_DTLS_NEW_EPOCH_EVENT) {
		printf("unexpected notification type %d\n",
		       notif->sn_header.sn_type);
		return -1;
	}
	sdne = &notif->sn_dtls_new_epoch_event;
	if (sdne->sdne_epoch != expected_epoch) {
		printf("epoch mismatch: expected %llu, got %llu\n",
		       expected_epoch, sdne->sdne_epoch);
		return -1;
	}
	printf("Received SCTP_DTLS_NEW_EPOCH_EVENT with epoch %llu\n",
	       sdne->sdne_epoch);
	return 0;
}

static int client_fake_dtls_handshake(int csk)
{
	int ret, flags = 0;
	char buf[128];

	if (get_chosen_config(csk))
		return -1;
	if (get_km_params(csk))
		return -1;
	if (subscribe_to_dtls_epoch_event(csk))
		return -1;

	if (set_recv_keys_1(csk))
		return -1;
	strcpy(buf, "dtls_handshake");
	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}

	/* Check for DTLS NEW EPOCH EVENT notification after epoch 4 */
	if (test_recv_dtls_epoch_notification(csk, 4))
		return -1;

	ret = recv_with_flags(csk, buf, sizeof(buf), &flags);
	if (ret < 0) {
		printf("failed to recv msg\n");
		return -1;
	}
	if (!(flags & MSG_PROTECTED)) {
		printf("msg not encypted\n");
		return -1;
	}
	if (set_send_keys_1(csk))
		return -1;

	if (set_enforce_protection(csk))
		return -1;
	printf("DTLS Handshake\n");
	return 0;
}

static int client_say_hi(int csk)
{
	int ret, flags = 0;
	char buf[128];

	strcpy(buf, "hi");
	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}
	ret = recv_with_flags(csk, buf, sizeof(buf), &flags);
	if (ret < 0) {
		printf("failed to recv msg\n");
		return -1;
	}
	if (!(flags & MSG_PROTECTED)) {
		printf("msg not encypted\n");
		return -1;
	}
	printf("Say Hi\n");
	return 0;
}

static int client_fake_dtls_rekey(int csk)
{
	int ret, flags = 0;
	char buf[128];

	strcpy(buf, "dtls_rekey");
	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}

	ret = recv_with_flags(csk, buf, sizeof(buf), &flags);
	if (ret < 0) {
		printf("failed to recv msg\n");
		return -1;
	}
	if (!(flags & MSG_PROTECTED)) {
		printf("msg not encypted\n");
		return -1;
	}

	if (set_send_keys_2(csk))
		return -1;
	printf("DTLS Rekey\n");
	return 0;
}

static int client_exit(int csk)
{
	char buf[128];
	int ret;

	strcpy(buf, "exit");
	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}
	recv(csk, NULL, 0, 0);
	printf("Exit\n");
	return 0;
}

static int client_use_old_key(int csk)
{
	if (set_send_keys_1(csk))
		return -1;
	printf("Use Old Key\n");
	return 0;
}

static int client_use_new_key(int csk)
{
	if (set_send_keys_2(csk))
		return -1;
	printf("Use New Key\n");
	return 0;
}

static int client_del_old_key(int csk)
{
	if (del_recv_keys_1(csk))
		return -1;
	printf("Del Old Key\n");
	return 0;
}

static int client_fake_dtls_crash(int csk)
{
	struct linger l;

	system("iptables -A OUTPUT -p sctp -j DROP");
	system("ip6tables -A OUTPUT -p sctp -j DROP");
	l.l_onoff = 1;
	l.l_linger = 0;
	if (setsockopt(csk, SOL_SOCKET, SO_LINGER, &l, sizeof(l)) < 0) {
		printf("failed to setsockopt SO_LINGER\n");
		system("iptables -D OUTPUT -p sctp -j DROP");
		system("ip6tables -D OUTPUT -p sctp -j DROP");
		return -1;
	}

	close(csk);
	system("iptables -D OUTPUT -p sctp -j DROP");
	system("ip6tables -D OUTPUT -p sctp -j DROP");
	printf("Abort Association\n");
	return 0;
}

static int do_client(int argc, char *argv[])
{
	struct sockaddr_storage remote = {}, local = {};
	unsigned int len;
	int csk, ret;

	if (argc < 5) {
		printf("%s client -4|6 IP PORT\n", argv[0]);
		return -1;
	}

	remote.ss_family = !strcmp(argv[2], "-4") ? AF_INET : AF_INET6;
	csk = socket(remote.ss_family, SOCK_STREAM, IPPROTO_SCTP);
	if (csk < 0) {
		printf("failed to create socket\n");
		return -1;
	}

	if (set_local_config(csk))
		return -1;
	if (set_replay_window(csk))
		return -1;

	set_addr(&remote, argv[3], argv[4], &len);
	ret = connect(csk, (struct sockaddr *)&remote, len);
	if (ret < 0) {
		printf("failed to connect to peer\n");
		return -1;
	}
	ret = getsockname(csk, (struct sockaddr *)&local, &len);
	if (ret) {
		printf("failed to getsockname\n");
		return -1;
	}

	if (client_fake_dtls_handshake(csk))
		return -1;

	if (client_say_hi(csk))
		return -1;

	if (client_fake_dtls_rekey(csk))
		return -1;

	if (client_say_hi(csk))
		return -1;

	if (client_use_old_key(csk))
		return -1;

	if (client_say_hi(csk))
		return -1;

	if (client_use_new_key(csk))
		return -1;

	if (client_say_hi(csk))
		return -1;

	if (get_stats(csk))
		return -1;

	if (client_del_old_key(csk))
		return -1;

	if (client_fake_dtls_crash(csk))
		return -1;

	/* Protected SCTP Restart */
	csk = socket(remote.ss_family, SOCK_STREAM, IPPROTO_SCTP);
	if (csk < 0) {
		printf("failed to create socket\n");
		return -1;
	}

	ret = bind(csk, (struct sockaddr *)&local, len);
	if (ret < 0) {
		printf("failed to bind to address\n");
		return -1;
	}

	if (set_local_config(csk))
		return -1;
	if (set_replay_window(csk))
		return -1;

	if (set_restart_keys(csk))
		return -1;

	ret = connect(csk, (struct sockaddr *)&remote, len);
	if (ret < 0) {
		printf("failed to connect to peer\n");
		return -1;
	}

	if (client_fake_dtls_handshake(csk))
		return -1;

	if (client_say_hi(csk))
		return -1;

	if (get_stats(csk))
		return -1;

	if (client_exit(csk))
		return -1;

	close(csk);

	return 0;
}

static int server_fake_dtls_handshake(int csk, char *buf)
{
	int ret;

	if (get_chosen_config(csk))
		return -1;
	if (get_km_params(csk))
		return -1;

	if (set_send_keys_1(csk))
		return -1;
	if (set_recv_keys_1(csk))
		return -1;

	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}

	if (set_enforce_protection(csk))
		return -1;
	printf("DTLS Handshake\n");
	return 0;

}

static int server_say_hi(int csk, char *buf)
{
	int ret;

	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}
	printf("Say Hi\n");
	return 0;
}

static int server_fake_dtls_rekey(int csk, char *buf)
{
	int ret;

	if (subscribe_to_dtls_epoch_event(csk))
		return -1;

	if (set_recv_keys_2(csk))
		return -1;

	ret = send(csk, buf, strlen(buf) + 1, 0);
	if (ret < 0) {
		printf("failed to send msg\n");
		return -1;
	}

	/* Check for DTLS NEW EPOCH EVENT notification after epoch 5 */
	if (test_recv_dtls_epoch_notification(csk, 5))
		return -1;
	printf("DTLS Rekey\n");
	return 0;
}

static int do_server(int argc, char *argv[])
{
	struct sockaddr_storage remote;
	int lsk, csk, ret;
	unsigned int len;
	char buf[128];

	if (argc < 5) {
		printf("%s server -4|6 IP PORT\n", argv[0]);
		return -1;
	}

	remote.ss_family = !strcmp(argv[2], "-4") ? AF_INET : AF_INET6;
	lsk = socket(remote.ss_family, SOCK_STREAM, IPPROTO_SCTP);
	if (lsk < 0) {
		printf("failed to create lsk\n");
		return -1;
	}

	if (argc >= 6) {
		ret = setsockopt(lsk, SOL_SOCKET, SO_BINDTODEVICE,
				argv[5], strlen(argv[5]) + 1);
		if (ret < 0) {
			printf("failed to bind to device\n");
			return -1;
		}
	}

	set_addr(&remote, argv[3], argv[4], &len);
	ret = bind(lsk, (struct sockaddr *)&remote, len);
	if (ret < 0) {
		printf("failed to bind to address\n");
		return -1;
	}

	if (set_local_config(lsk))
		return -1;
	if (set_replay_window(lsk))
		return -1;

	ret = listen(lsk, 5);
	if (ret < 0) {
		printf("failed to listen on port\n");
		return -1;
	}

	csk = accept(lsk, (struct sockaddr *)NULL, (socklen_t *)NULL);
	if (csk < 0) {
		printf("failed to accept new client\n");
		return -1;
	}

	if (set_restart_keys(csk))
		return -1;

	while (1) {
		memset(buf, 0, sizeof(buf));
		ret = recv(csk, buf, sizeof(buf), 0);
		if (ret <= 0) {
			printf("failed to recv msg\n");
			return -1;
		}
		if (!strcmp(buf, "dtls_handshake")) {
			if (server_fake_dtls_handshake(csk, buf))
				return -1;
		} else if (!strcmp(buf, "dtls_rekey")) {
			if (server_fake_dtls_rekey(csk, buf))
				return -1;
		} else if (!strcmp(buf, "hi")) {
			if (server_say_hi(csk, buf))
				return -1;
		} else {
			break;
		}
	}

	close(csk);
	close(lsk);

	return 0;
}

int main(int argc, char *argv[])
{
	if (argc < 2 ||
	    (strcmp(argv[1], "server") && strcmp(argv[1], "client"))) {
		printf("%s server|client ...\n", argv[0]);
		return -1;
	}

	if (!strcmp(argv[1], "client"))
		return do_client(argc, argv);

	return do_server(argc, argv);
}
