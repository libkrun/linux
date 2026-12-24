// SPDX-License-Identifier: GPL-2.0
/*
 * A thread blocked in recv() on a TSI stream socket must not stall a send()
 * from another thread on the same socket.
 *
 * Runs only in a guest with TSI socket hijacking enabled.
 */
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../kselftest_harness.h"

/* Must be fixed: TSI does not handle listening on port 0. */
#define TEST_PORT	47123
#define PEER_WAIT_MS	3000

static int tsi_hijack_enabled(void)
{
	char cmdline[4096] = "";
	FILE *f = fopen("/proc/cmdline", "r");

	if (!f)
		return 0;
	if (!fgets(cmdline, sizeof(cmdline), f))
		cmdline[0] = '\0';
	fclose(f);
	return strstr(cmdline, "tsi_hijack") != NULL;
}

/*
 * Reply 'k' if the client's byte arrives in time, or 't' if it does not. Either
 * reply wakes the client's recv(), so the test cannot hang on a broken kernel.
 */
static int peer(int listener)
{
	struct pollfd pfd = { .events = POLLIN };
	char reply, byte;

	pfd.fd = accept(listener, NULL, NULL);
	if (pfd.fd < 0)
		return 1;

	reply = poll(&pfd, 1, PEER_WAIT_MS) == 1 ? 'k' : 't';
	if (send(pfd.fd, &reply, 1, 0) != 1)
		return 1;

	/* Wait for the client to close. */
	while (recv(pfd.fd, &byte, 1, 0) > 0)
		;
	return 0;
}

struct reader {
	int fd;
	ssize_t len;
	char byte;
};

static void *read_one(void *arg)
{
	struct reader *r = arg;

	r->len = recv(r->fd, &r->byte, 1, 0);
	return NULL;
}

TEST(send_while_recv_blocked)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(TEST_PORT),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct reader reader = {};
	int listener, status;
	pthread_t thread;
	pid_t pid;

	if (!tsi_hijack_enabled())
		SKIP(return, "TSI socket hijacking is not enabled");

	listener = socket(AF_INET, SOCK_STREAM, 0);
	ASSERT_GE(listener, 0);
	ASSERT_EQ(0, bind(listener, (struct sockaddr *)&addr, sizeof(addr)));
	ASSERT_EQ(0, listen(listener, 1));

	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0)
		_exit(peer(listener));

	reader.fd = socket(AF_INET, SOCK_STREAM, 0);
	ASSERT_GE(reader.fd, 0);
	ASSERT_EQ(0, connect(reader.fd, (struct sockaddr *)&addr, sizeof(addr)));

	ASSERT_EQ(0, pthread_create(&thread, NULL, read_one, &reader));
	sleep(1);	/* let the reader block in recv() */

	EXPECT_EQ(1, send(reader.fd, "x", 1, 0));

	ASSERT_EQ(0, pthread_join(thread, NULL));
	ASSERT_EQ(1, reader.len);
	EXPECT_EQ('k', reader.byte) {
		TH_LOG("send() was blocked behind recv()");
	}

	close(reader.fd);
	close(listener);
	ASSERT_EQ(pid, waitpid(pid, &status, 0));
	EXPECT_EQ(0, status);
}

TEST_HARNESS_MAIN
