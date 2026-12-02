/*
* Author: Manoj Ampalam <manoj.ampalam@microsoft.com>
*/

#include "includes.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/un.h>
#include <sddl.h>
#include "misc.h"
#include "monitor_fdpass.h"
#include "misc_internal.h"
#include "../test_helper/test_helper.h"
#include "tests.h"

#define PORT "34912"  
#define BACKLOG 2  
#define SMALL_RECV_BUF_SIZE 128

int w32_close_mux_pipe(int, int);

#pragma warning(disable:4267)

int listen_fd, accept_fd, connect_fd, retValue;
struct addrinfo hints, *servinfo;
fd_set read_set, write_set, except_set;
struct timeval time_val;
struct sockaddr_storage their_addr;
int their_addr_len = sizeof(their_addr);
char *send_buf, *recv_buf;

int
w32_unw32_set_nonblock(int fd)
{
	int val;

	val = fcntl(fd, F_GETFL, 0);
	if (val < 0)
		return (-1);

	if (!(val & O_NONBLOCK))
		return (0);
	
	val &= ~O_NONBLOCK;
	if (fcntl(fd, F_SETFL, val) == -1)
		return (-1);
	
	return (0);
}

int
w32_set_nonblock(int fd)
{
	int val;

	val = fcntl(fd, F_GETFL, 0);
	if (val < 0)
		return (-1);

	if (val & O_NONBLOCK)
		return (0);
	
	val |= O_NONBLOCK;
	if (fcntl(fd, F_SETFL, val) == -1)
		return (-1);
	
	return (0);
}

void 
prep_input_buffer(char* buf, int size, int seed)
{
	int ctr = 1;
	int *cur = (int*)buf;
	for (; size; size -= 4) {
		*(cur++) = ctr;
		ctr += seed;
	}
}

void 
socket_fd_tests()
{
	fd_set set, *pset;
	pset = &set;

	{
		TEST_START("fd_set initial state");
		
		FD_ZERO(pset);
		ASSERT_CHAR_EQ(0, FD_ISSET(0, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(1, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(2, pset));
		
		TEST_DONE();
	}

	{
		TEST_START("FD_SET");

		FD_SET(0, pset);
		FD_SET(1, pset);
		ASSERT_CHAR_EQ(1, FD_ISSET(0, pset));
		ASSERT_CHAR_EQ(1, FD_ISSET(1, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(2, pset));

		TEST_DONE();
	}

	{
		TEST_START("FD_CLR");
		
		FD_CLR(0, pset);
		ASSERT_CHAR_EQ(0, FD_ISSET(0, pset));
		ASSERT_CHAR_EQ(1, FD_ISSET(1, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(2, pset));

		TEST_DONE();
	}

	{
		TEST_START("FD_ZERO");
		
		FD_ZERO(pset);
		ASSERT_CHAR_EQ(0, FD_ISSET(0, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(1, pset));
		ASSERT_CHAR_EQ(0, FD_ISSET(2, pset));
		
		TEST_DONE();
	}

	{
		TEST_START("BAD FDs");
		
		ASSERT_INT_EQ(accept(-1, NULL, NULL), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(setsockopt(MAX_FDS, 0, 0, NULL, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		/*0,1,2 fd's are initialized */
		ASSERT_INT_EQ(getsockopt(3, 0, 0, NULL, NULL), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(getsockname(4, NULL, NULL), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(getpeername(5, NULL, NULL), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(listen(6, 2), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(bind(7, NULL, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(connect(8, NULL, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(recv(9, NULL, 0, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(send(10, NULL, 0, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(shutdown(11, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(read(MAX_FDS + 1, NULL, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(write(INFINITE, NULL, 0), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(fstat(11, NULL), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(isatty(12), 0);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_PTR_EQ(fdopen(13, NULL), NULL);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(close(14), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(fcntl(15, 1), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(dup(16), -1);
		ASSERT_INT_EQ(errno, EBADF);
		ASSERT_INT_EQ(dup2(17, 18), -1);
		ASSERT_INT_EQ(errno, EBADF);
		FD_ZERO(&read_set);
		FD_SET(20, &read_set);
		ASSERT_INT_EQ(select(21, &read_set, NULL, NULL, &time_val), -1);
		ASSERT_INT_EQ(errno, EBADF);
		FD_ZERO(&write_set);
		FD_SET(21, &write_set);
		ASSERT_INT_EQ(select(22, NULL, &write_set, NULL, &time_val), -1);
		ASSERT_INT_EQ(errno, EBADF);
		
		TEST_DONE();
	}

	{
		TEST_START("socket failures");
		
		ASSERT_INT_EQ(setsockopt(0, 0, SO_RCVTIMEO, NULL, 0), -1);
		ASSERT_INT_EQ(errno, ENOTSOCK);
		connect_fd = socket(AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP);
		ASSERT_INT_NE(connect_fd, -1);
		ASSERT_INT_EQ(setsockopt(connect_fd, 0, SO_RCVTIMEO, NULL, 0), -1);
		ASSERT_INT_EQ(errno, ENOTSUP);
		close(connect_fd);
		
		TEST_DONE();
	}

	{
		TEST_START("min fd allocation");
		
		connect_fd = socket(AF_INET, SOCK_STREAM, 0);
		ASSERT_INT_EQ(connect_fd, 3);
		listen_fd = socket(AF_INET, SOCK_STREAM, 0);
		ASSERT_INT_EQ(listen_fd, 4);
		close(connect_fd);
		connect_fd = socket(AF_INET, SOCK_STREAM, 0);
		ASSERT_INT_EQ(connect_fd, 3); /*minimum free fd gets allocated*/
		close(connect_fd);
		close(listen_fd);
		
		TEST_DONE();
	}
}

void 
socket_blocking_io_tests()
{
	char* small_send_buf = "sample payload";
	char small_recv_buf[SMALL_RECV_BUF_SIZE];

	{
		TEST_START("Basic IPv4 client server connection setup");
		
		memset(&hints, 0, sizeof(hints));
		hints.ai_socktype = SOCK_STREAM;
		retValue = getaddrinfo("127.0.0.1", PORT, &hints, &servinfo);
		ASSERT_INT_EQ(retValue, 0);
		listen_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(listen_fd, -1);
		retValue = bind(listen_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		retValue = listen(listen_fd, BACKLOG);
		ASSERT_INT_EQ(retValue, 0);
		//call listen again??
		connect_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(connect_fd, -1);
		retValue = connect(connect_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		//call connect again??
		their_addr_len = sizeof(their_addr);
		accept_fd = accept(listen_fd, (struct sockaddr*)&their_addr, &their_addr_len);
		ASSERT_INT_NE(accept_fd, -1);
		retValue = close(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		//call accept after listen_fd is closed??
		
		TEST_DONE();
	}

	{
		TEST_START("send failures");
		
		retValue = send(accept_fd, NULL, 4, 0);/*invalid buffer*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EINVAL);
		retValue = send(accept_fd, small_send_buf, 0, 0); /*invalid buffer*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EINVAL);
		retValue = send(accept_fd, small_send_buf, strlen(small_send_buf), 4); /*flags not supported yet*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, ENOTSUP);
		
		TEST_DONE();
	}

	{
		TEST_START("basic send s->c");

		retValue = send(accept_fd, small_send_buf, strlen(small_send_buf), 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));

		TEST_DONE();
	}

	{
		TEST_START("recv failures");

		retValue = recv(connect_fd, NULL, SMALL_RECV_BUF_SIZE, 0); /* invalid buffer*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EINVAL);
		retValue = recv(connect_fd, small_recv_buf, 0, 0); /*invalid buffer*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EINVAL);
		retValue = recv(connect_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 6); /*flags not supported yet*/
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, ENOTSUP);

		TEST_DONE();
	}

	{
		TEST_START("basic recv s->c");

		retValue = recv(connect_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));
		small_recv_buf[retValue] = '\0';
		ASSERT_STRING_EQ(small_send_buf, small_recv_buf);
		memset(small_recv_buf, 0, sizeof(small_recv_buf));
		
		TEST_DONE();
	}

	{
		TEST_START("basic send recv c->s");

		retValue = send(connect_fd, small_send_buf, strlen(small_send_buf), 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));
		retValue = recv(accept_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));
		small_recv_buf[retValue] = '\0';
		ASSERT_STRING_EQ(small_send_buf, small_recv_buf);
		memset(small_recv_buf, 0, sizeof(small_recv_buf));
		
		TEST_DONE();
	}

	{
		TEST_START("shutdown SD_SEND");

		retValue = shutdown(connect_fd, SD_SEND);
		ASSERT_INT_EQ(retValue, 0);
		retValue = recv(accept_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0); /* send on other side is shutdown*/
		ASSERT_INT_EQ(retValue, 0);
		retValue = shutdown(accept_fd, SD_SEND);
		ASSERT_INT_EQ(retValue, 0);
		retValue = recv(connect_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0); /* send on other side is shutdown*/
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	{
		TEST_START("shutdown SD_RECEIVE");

		retValue = shutdown(connect_fd, SD_RECEIVE);
		ASSERT_INT_EQ(retValue, 0);
		retValue = send(accept_fd, small_send_buf, strlen(small_send_buf), 0);
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, ECONNRESET);
		retValue = shutdown(accept_fd, SD_RECEIVE);
		ASSERT_INT_EQ(retValue, 0);
		retValue = send(connect_fd, small_send_buf, strlen(small_send_buf), 0);
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, ECONNRESET);
		
		TEST_DONE();
	}

	{
		TEST_START("basic close");

		retValue = close(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = close(accept_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	freeaddrinfo(servinfo);
}

void 
socket_nonblocking_io_tests()
{
	char* small_send_buf = "sample payload";
	char small_recv_buf[SMALL_RECV_BUF_SIZE];

	{
		TEST_START("IPv6 sockets setup");
		
		memset(&hints, 0, sizeof(hints));
		hints.ai_socktype = SOCK_STREAM;
		retValue = getaddrinfo("::1", PORT, &hints, &servinfo);
		ASSERT_INT_EQ(retValue, 0);
		listen_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(listen_fd, -1);
		retValue = bind(listen_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		retValue = listen(listen_fd, BACKLOG);
		ASSERT_INT_EQ(retValue, 0);
		connect_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(connect_fd, -1);
		
		TEST_DONE();
	}

	{
		TEST_START("non blocking accept and connect");

		retValue = w32_set_nonblock(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		accept_fd = accept(listen_fd, NULL, NULL);
		ASSERT_INT_EQ(accept_fd, -1);
		ASSERT_INT_EQ(errno, EAGAIN);
		retValue = w32_set_nonblock(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = connect(connect_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		/* connect is too fast to block
		ASSERT_INT_EQ(ret, -1);
		ASSERT_INT_EQ(errno, EINPROGRESS); */
		ASSERT_INT_EQ(retValue, 0);
		retValue = w32_unw32_set_nonblock(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		accept_fd = accept(listen_fd, NULL, NULL);
		ASSERT_INT_NE(accept_fd, -1);
		retValue = close(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	{
		TEST_START("non blocking recv");

		retValue = w32_set_nonblock(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = recv(connect_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0);
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EAGAIN);
		retValue = w32_unw32_set_nonblock(accept_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = send(accept_fd, small_send_buf, strlen(small_send_buf), 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));
		retValue = w32_unw32_set_nonblock(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = recv(connect_fd, small_recv_buf, SMALL_RECV_BUF_SIZE, 0);
		ASSERT_INT_EQ(retValue, strlen(small_send_buf));
		small_recv_buf[retValue] = '\0';
		ASSERT_STRING_EQ(small_send_buf, small_recv_buf);
		memset(small_recv_buf, 0, sizeof(small_recv_buf));
		
		TEST_DONE();
	}

	{
		TEST_START("non blocking send");
		
		send_buf = malloc(10 * 1024);
		ASSERT_PTR_NE(send_buf, NULL);
		retValue = w32_set_nonblock(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = 1;
		while (retValue > 0) {
			retValue = send(connect_fd, send_buf, 10 * 1024, 0);
		}
		ASSERT_INT_EQ(retValue, -1);
		ASSERT_INT_EQ(errno, EAGAIN);
		retValue = close(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = close(accept_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	free(send_buf);
	freeaddrinfo(servinfo);
}

void 
socket_select_tests() {
	int s, r;
	int num_bytes = 1024 * 1024 * 4; //4 MB
	int bytes_sent = 0;
	int bytes_received = 0;
	int seed = 326;
	int eagain_results = 0;

	{
		TEST_START("select listen");

		memset(&hints, 0, sizeof(hints));
		hints.ai_socktype = SOCK_STREAM;
		retValue = getaddrinfo("127.0.0.1", PORT, &hints, &servinfo);
		ASSERT_INT_EQ(retValue, 0);
		listen_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(listen_fd, -1);
		retValue = bind(listen_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		retValue = listen(listen_fd, BACKLOG);
		ASSERT_INT_EQ(retValue, 0);
		connect_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(connect_fd, -1);
		retValue = connect(connect_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		retValue = w32_set_nonblock(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		time_val.tv_sec = 60;
		time_val.tv_usec = 0;
		FD_ZERO(&read_set);
		FD_SET(listen_fd, &read_set);
		retValue = select(listen_fd + 1, &read_set, NULL, NULL, &time_val);
		ASSERT_INT_NE(retValue, -1);
		ASSERT_INT_EQ(FD_ISSET(listen_fd, &read_set), 1);
		accept_fd = accept(listen_fd, NULL, NULL);
		ASSERT_INT_NE(accept_fd, -1);
		retValue = close(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	{
		TEST_START("select send and recv");

		s = accept_fd;
		r = connect_fd;
		retValue = w32_set_nonblock(s);
		ASSERT_INT_EQ(retValue, 0);
		retValue = w32_set_nonblock(r);
		ASSERT_INT_EQ(retValue, 0);
		send_buf = malloc(num_bytes);
		recv_buf = malloc(num_bytes + 1);
		ASSERT_PTR_NE(send_buf, NULL);
		ASSERT_PTR_NE(recv_buf, NULL);
		prep_input_buffer(send_buf, num_bytes, 17);
		FD_ZERO(&read_set);
		FD_ZERO(&write_set);
		FD_SET(s, &write_set);
		FD_SET(r, &read_set);
		while (-1 != select(max(r, s) + 1, &read_set, &write_set, NULL, &time_val)) {
			if (FD_ISSET(s, &write_set)) {
				while ((bytes_sent < num_bytes) && ((retValue = send(s, send_buf + bytes_sent, num_bytes - bytes_sent, 0)) > 0))
					bytes_sent += retValue;
				if (bytes_sent < num_bytes) {
					ASSERT_INT_EQ(retValue, -1);
					ASSERT_INT_EQ(errno, EAGAIN);
					eagain_results++;
				}
			}

			if (FD_ISSET(r, &read_set)) {
				while ((retValue = recv(r, recv_buf + bytes_received, num_bytes - bytes_received + 1, 0)) > 0)
					bytes_received += retValue;
				if (retValue == 0)
					break;
				ASSERT_INT_EQ(retValue, -1);
				ASSERT_INT_EQ(errno, EAGAIN);
				eagain_results++;
			}

			if (bytes_sent < num_bytes)
				FD_SET(s, &write_set);
			else {
				FD_CLR(s, &write_set);
				retValue = shutdown(s, SD_SEND);
				ASSERT_INT_EQ(retValue, 0);
			}
			FD_SET(r, &read_set);
		}

		/*ensure that we hit send and recv paths that returned EAGAIN. Else it would not have touched the async paths*/
		/*if this assert is being hit, then num_bytes is too small. up it*/
		ASSERT_INT_GT(eagain_results, 0);
		ASSERT_INT_EQ(bytes_sent, bytes_received);
		ASSERT_INT_EQ(memcmp(send_buf, recv_buf, num_bytes), 0);
		retValue = close(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = close(accept_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	freeaddrinfo(servinfo);
}

void 
socket_typical_ssh_payload_tests() {
	int s, r;
	int max_bytes = 1024 * 700; //700KB
	int max_packetsize = 1024 * 5, bytes_sent = 0;
	int packets_sent = 0;
	int packets_received = 0;
	int send_packet_remaining = 0, recv_packet_remaining = 0;
	int eagain_results = 0;

	{
		TEST_START("connection setup");
		
		memset(&hints, 0, sizeof(hints));
		hints.ai_socktype = SOCK_STREAM;
		retValue = getaddrinfo("127.0.0.1", PORT, &hints, &servinfo);
		ASSERT_INT_EQ(retValue, 0);
		listen_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(listen_fd, -1);
		retValue = bind(listen_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		retValue = listen(listen_fd, BACKLOG);
		ASSERT_INT_EQ(retValue, 0);
		connect_fd = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
		ASSERT_INT_NE(connect_fd, -1);
		retValue = connect(connect_fd, servinfo->ai_addr, servinfo->ai_addrlen);
		ASSERT_INT_EQ(retValue, 0);
		accept_fd = accept(listen_fd, NULL, NULL);
		ASSERT_INT_NE(accept_fd, -1);
		retValue = close(listen_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	{
		TEST_START("select send and recv packets");

		r = accept_fd;
		s = connect_fd;
		retValue = w32_set_nonblock(s);
		ASSERT_INT_EQ(retValue, 0);
		retValue = w32_set_nonblock(r);
		ASSERT_INT_EQ(retValue, 0);
		send_buf = malloc(max_bytes);
		recv_buf = malloc(max_bytes + 1);
		ASSERT_PTR_NE(send_buf, NULL);
		ASSERT_PTR_NE(recv_buf, NULL);
		FD_ZERO(&read_set);
		FD_ZERO(&write_set);
		FD_SET(s, &write_set);
		FD_SET(r, &read_set);

		int total = 0;
		while (-1 != select(max(r, s) + 1, &read_set, &write_set, NULL, &time_val)) {
			if (FD_ISSET(s, &write_set)) {
				while ((send_packet_remaining) && ((retValue = send(s, send_buf, send_packet_remaining, 0)) > 0)) {
					send_packet_remaining -= retValue;
					bytes_sent += retValue;
				}

				if (send_packet_remaining) {
					ASSERT_INT_EQ(retValue, -1);
					ASSERT_INT_EQ(errno, EAGAIN);
				}
				else if (bytes_sent < max_bytes) {
					send_packet_remaining = (rand()*(max_packetsize - 100) / RAND_MAX) + 100;
					retValue = send(s, &send_packet_remaining, 4, 0);
					if (retValue == -1) {
						send_packet_remaining = 0; //we'll try again when io is ready
					}
					else if (retValue < 4)
						/*unfortunate - sent half the header, we'll bail the test out*/
						ASSERT_INT_EQ(1, 0);
					else {
						ASSERT_INT_EQ(retValue, 4);
						packets_sent++;
						//printf("sending packet of size %d\n", send_packet_remaining);
					}
				}
			}

			if (FD_ISSET(r, &read_set)) {
				while (recv_packet_remaining && ((retValue = recv(r, recv_buf, recv_packet_remaining, 0)) > 0)) {
					recv_packet_remaining -= retValue;
				}

				if (recv_packet_remaining) {
					ASSERT_INT_EQ(retValue, -1);
					ASSERT_INT_EQ(errno, EAGAIN);
				}
				else {
					retValue = recv(r, &recv_packet_remaining, 4, 0);
					if (retValue == -1) {
						ASSERT_INT_EQ(retValue, -1);
						ASSERT_INT_EQ(errno, EAGAIN);
					}
					else if (retValue == 0)
						break;
					else if (retValue < 4)
						/*unfortunate.. read partial header, bail out*/
						ASSERT_INT_EQ(1, 0);
					else {
						ASSERT_INT_EQ(retValue, 4);
						packets_received++;
						//printf("recevied packet of size %d\n", recv_packet_remaining);
					}
				}
			}

			if ((bytes_sent >= max_bytes) && (send_packet_remaining == 0)) {
				FD_CLR(s, &write_set);
				retValue = shutdown(s, SD_SEND);
				ASSERT_INT_EQ(retValue, 0);
			}
			else
				FD_SET(s, &write_set);

			FD_SET(r, &read_set);
		}

		ASSERT_INT_EQ(packets_sent, packets_received);
		retValue = close(connect_fd);
		ASSERT_INT_EQ(retValue, 0);
		retValue = close(accept_fd);
		ASSERT_INT_EQ(retValue, 0);
		
		TEST_DONE();
	}

	freeaddrinfo(servinfo);
}

static int
mux_test_bind(const char *path)
{
	struct sockaddr_un addr;
	int fd = w32_mux_socket(1000);

	ASSERT_INT_NE(fd, -1);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	ASSERT_INT_LT(strlcpy(addr.sun_path, path, sizeof(addr.sun_path)),
	    sizeof(addr.sun_path));
	ASSERT_INT_EQ(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
	return fd;
}

/* A client may connect while impersonating. Its process primary token still
 * matches the master, even if the pipe was opened under restrictions. */
static void
mux_assert_writer_denied(HANDLE writer)
{
	int listener, client, peer, connected, wrote = -1, connect_errno;
	struct sockaddr_un addr = { 0 };
	uid_t uid;
	gid_t gid;
	char byte;

	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path),
	    "\\\\.\\pipe\\openssh-test-restricted-%lu", GetCurrentProcessId());
	listener = w32_mux_listener(addr.sun_path);
	ASSERT_INT_NE(listener, -1);
	client = w32_mux_socket(1000);
	ASSERT_INT_NE(client, -1);
	ASSERT_INT_NE(ImpersonateLoggedOnUser(writer), 0);
	connected = connect(client, (struct sockaddr *)&addr, sizeof(addr));
	connect_errno = errno;
	if (connected == 0)
		wrote = write(client, "x", 1);
	ASSERT_INT_NE(RevertToSelf(), 0);
	if (connected == 0) {
		ASSERT_INT_EQ(wrote, 1);
		peer = accept(listener, NULL, NULL);
		ASSERT_INT_NE(peer, -1);
		ASSERT_INT_EQ(getpeereid(peer, &uid, &gid), 0);
		ASSERT_INT_EQ(read(peer, &byte, 1), 1);
		ASSERT_INT_EQ(w32_mux_check_writer(peer), -1);
		ASSERT_INT_EQ(errno, EPERM);
		ASSERT_INT_EQ(close(peer), 0);
	} else
		ASSERT_INT_EQ(connect_errno, EACCES);
	ASSERT_INT_EQ(close(client), 0);
	ASSERT_INT_EQ(close(listener), 0);
}

static void
mux_restricted_writer_test(void)
{
	TOKEN_GROUPS *groups;
	HANDLE token, restricted;
	SID_AND_ATTRIBUTES limit = { 0 };
	LUID_AND_ATTRIBUTES privilege = { 0 };
	DWORD n = 0;
	TEST_START("mux rejects restricted effective pipe identity");
	ASSERT_INT_NE(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY,
	    &token), 0);
	GetTokenInformation(token, TokenGroups, NULL, 0, &n);
	ASSERT_INT_NE(n, 0);
	groups = malloc(n);
	ASSERT_PTR_NE(groups, NULL);
	ASSERT_INT_NE(GetTokenInformation(token, TokenGroups, groups, n, &n), 0);
	for (DWORD i = 0; i < groups->GroupCount; i++)
		if ((groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
			limit.Sid = groups->Groups[i].Sid;
	/* Service logons may lack a logon SID. */
	if (limit.Sid == NULL)
		limit.Sid = groups->Groups[0].Sid;
	ASSERT_INT_NE(CreateRestrictedToken(token, 0, 0, NULL, 0, NULL, 1, &limit,
	    &restricted), 0);
	free(groups);
	ASSERT_INT_EQ(w32_mux_token_matches(restricted, token), FALSE);
	mux_assert_writer_denied(restricted);
	CloseHandle(restricted);

	/* Removing a privilege does not add a restricting SID. */
	ASSERT_INT_NE(LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege",
	    &privilege.Luid), 0);
	ASSERT_INT_NE(CreateRestrictedToken(token, 0, 0, NULL, 1, &privilege,
	    0, NULL, &restricted), 0);
	ASSERT_INT_EQ(IsTokenRestricted(restricted), FALSE);
	ASSERT_INT_EQ(w32_mux_token_matches(restricted, token), FALSE);
	CloseHandle(restricted);
	CloseHandle(token);
	TEST_DONE();
}

static void
mux_token_policy_test(void)
{
	HANDLE self;
	struct w32_mux_token_policy policy;

	TEST_START("mux admission matches the Windows session and mandatory policy");
	ASSERT_INT_NE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self), 0);
	ASSERT_INT_NE(w32_mux_read_token_policy(self, &policy), 0);
	ASSERT_INT_NE(w32_mux_token_has_policy(self, &policy), 0);
	policy.session_id ^= 1;
	ASSERT_INT_EQ(w32_mux_token_has_policy(self, &policy), FALSE);
	policy.session_id ^= 1;
	policy.ui_access ^= 1;
	ASSERT_INT_EQ(w32_mux_token_has_policy(self, &policy), FALSE);
	policy.ui_access ^= 1;
	policy.mandatory.Policy ^= TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
	ASSERT_INT_EQ(w32_mux_token_has_policy(self, &policy), FALSE);
	CloseHandle(self);
	TEST_DONE();
}

static void
mux_other_logon_test(void)
{
	HANDLE token, other;
	TOKEN_STATISTICS before, after;
	DWORD len;

	TEST_START("mux isolates separate logons of the same account");
	/* NEW_CREDENTIALS clones the local identity with a fresh logon LUID.
	 * The fixture accesses only a local pipe, never a network resource. */
	ASSERT_INT_NE(LogonUserW(L"openssh-mux-fixture", L".", L"unused",
	    LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, &other), 0);
	ASSERT_INT_NE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token), 0);
	ASSERT_INT_NE(GetTokenInformation(token, TokenStatistics, &before,
	    sizeof(before), &len), 0);
	ASSERT_INT_NE(GetTokenInformation(other, TokenStatistics, &after,
	    sizeof(after), &len), 0);
	ASSERT_INT_NE(memcmp(&before.AuthenticationId, &after.AuthenticationId,
	    sizeof(LUID)), 0);
	ASSERT_INT_EQ(w32_mux_token_matches(other, token), FALSE);
	mux_assert_writer_denied(other);
	CloseHandle(other);
	CloseHandle(token);
	TEST_DONE();
}

/* Exercise the identification-level decision directly, independently of
 * named pipe ACLs, integrity levels or differences in the privilege set. */
static void
mux_identification_test(void)
{
	typedef LONG (NTAPI *create_lowbox_fn)(PHANDLE, HANDLE, ACCESS_MASK,
	    PVOID, PSID, ULONG, PSID_AND_ATTRIBUTES, ULONG, HANDLE *);
	create_lowbox_fn create_lowbox;
	HANDLE self, lowbox, identity;
	PSID package;
	TOKEN_USER *user;
	DWORD len = 0, container;
	HANDLE sources[2];

	TEST_START("mux admits ordinary identification tokens and rejects AppContainer identity");
	ASSERT_INT_NE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE,
	    &self), 0);
	GetTokenInformation(self, TokenUser, NULL, 0, &len);
	ASSERT_INT_NE(len, 0);
	user = malloc(len);
	ASSERT_PTR_NE(user, NULL);
	ASSERT_INT_NE(GetTokenInformation(self, TokenUser, user, len, &len), 0);

	/* This API has no import library. No profile or child process is needed. */
	create_lowbox = (create_lowbox_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
	    "NtCreateLowBoxToken");
	ASSERT_PTR_NE(create_lowbox, NULL);
	ASSERT_INT_NE(ConvertStringSidToSidW(L"S-1-15-2-101-102-103-104-105-106-107",
	    &package), 0);
	ASSERT_INT_EQ(create_lowbox(&lowbox, self, TOKEN_QUERY | TOKEN_DUPLICATE,
	    NULL, package, 0, NULL, 0, NULL), 0);
	LocalFree(package);
	ASSERT_INT_NE(GetTokenInformation(lowbox, TokenIsAppContainer, &container,
	    sizeof(container), &len), 0);
	ASSERT_INT_NE(container, 0);
	sources[0] = self;
	sources[1] = lowbox;
	for (int i = 0; i < 2; i++) {
		ASSERT_INT_NE(DuplicateTokenEx(sources[i], TOKEN_QUERY, NULL,
		    SecurityIdentification, TokenImpersonation, &identity), 0);
		ASSERT_INT_EQ(w32_mux_user_access(identity, user->User.Sid), i == 0);
		ASSERT_INT_EQ(w32_mux_token_matches(identity, self), i == 0);
		CloseHandle(identity);
	}
	CloseHandle(lowbox);
	CloseHandle(self);
	free(user);
	TEST_DONE();
}

/* The unit's own handles are offered over an authenticated local test pipe. */
static int
mux_test_import_sync(int client, int peer, HANDLE h)
{
	unsigned int record[5] = { 0x77465044, GetCurrentProcessId(), 0, 0, 3 };
	uint64_t value = (uintptr_t)h;

	memcpy(&record[2], &value, sizeof(value));
	ASSERT_INT_EQ(write(client, record, sizeof(record)), sizeof(record));
	return mm_receive_fd(peer);
}

static void
mux_output_tests(int client, int peer)
{
	HANDLE reader, writer;
	SOCKET sock;
	char data[16384], result[sizeof(data)];
	DWORD n, got = 0;
	int fd, rc;
	ULONGLONG start;

	TEST_START("socket handle in inherited stdio is rejected as a pipe");
	sock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
	ASSERT_INT_NE(sock, INVALID_SOCKET);
	ASSERT_INT_EQ(GetFileType((HANDLE)sock), FILE_TYPE_PIPE);
	ASSERT_INT_EQ(mux_test_import_sync(client, peer, (HANDLE)sock), -1);
	ASSERT_INT_EQ(errno, ENOTSUP);
	closesocket(sock);
	TEST_DONE();

	TEST_START("imported output acknowledges delivery and abandons a pending write");
	ASSERT_INT_NE(CreatePipe(&reader, &writer, NULL, 4096), 0);
	fd = mux_test_import_sync(client, peer, writer);
	ASSERT_INT_NE(fd, -1);
	CloseHandle(writer);
	ASSERT_INT_EQ(fcntl(fd, F_SETFL, O_NONBLOCK), 0);
	memset(data, 'a', sizeof(data));

	ASSERT_INT_EQ(write(fd, data, sizeof(data)), -1);
	ASSERT_INT_EQ(errno, EAGAIN);
	start = GetTickCount64();
	while (got < sizeof(result)) {
		DWORD available;
		ASSERT_INT_NE(PeekNamedPipe(reader, NULL, 0, NULL, &available, NULL), 0);
		if (!available) {
			ASSERT_INT_LT(GetTickCount64() - start, 5000);
			SleepEx(5, TRUE);
			continue;
		}
		ASSERT_INT_NE(ReadFile(reader, result + got,
		    min(available, sizeof(result) - got), &n, NULL), 0);
		ASSERT_INT_NE(n, 0);
		got += n;
	}
	ASSERT_INT_EQ(memcmp(data, result, sizeof(data)), 0);
	start = GetTickCount64();
	do {
		SleepEx(5, TRUE);
		rc = write(fd, data, sizeof(data));
	} while (rc == -1 && errno == EAGAIN && GetTickCount64() - start < 2000);
	ASSERT_INT_EQ(rc, sizeof(data));
	ASSERT_INT_NE(PeekNamedPipe(reader, NULL, 0, NULL, &n, NULL), 0);
	ASSERT_INT_EQ(n, 0);

	ASSERT_INT_EQ(write(fd, data, sizeof(data)), -1);
	ASSERT_INT_EQ(errno, EAGAIN);
	start = GetTickCount64();
	ASSERT_INT_EQ(close(fd), 0);
	ASSERT_INT_LT(GetTickCount64() - start, 1000);
	CloseHandle(reader);
	TEST_DONE();

	TEST_START("failed final output is not acknowledged");
	ASSERT_INT_NE(CreatePipe(&reader, &writer, NULL, 4096), 0);
	fd = mux_test_import_sync(client, peer, writer);
	ASSERT_INT_NE(fd, -1);
	CloseHandle(writer);
	ASSERT_INT_EQ(fcntl(fd, F_SETFL, O_NONBLOCK), 0);
	ASSERT_INT_EQ(write(fd, data, sizeof(data)), -1);
	ASSERT_INT_EQ(errno, EAGAIN);
	CloseHandle(reader);
	start = GetTickCount64();
	do {
		SleepEx(5, TRUE);
		rc = write(fd, data, sizeof(data));
	} while (rc == -1 && errno == EAGAIN && GetTickCount64() - start < 2000);
	ASSERT_INT_EQ(rc, -1);
	ASSERT_INT_EQ(errno, EPIPE);
	ASSERT_INT_EQ(close(fd), 0);
	TEST_DONE();
}

static void
mux_pipe_tests(void)
{
	char path[128], other[128], absolute[PATH_MAX];
	struct sockaddr_un addr;
	int listener, second, client, peer, p[2], received, i, sentinel;
	uid_t uid;
	gid_t gid;
	char byte;
	/* Same packed layout as the descriptor-transfer wire record. */
	unsigned char invalid[20] = { 0 };
	unsigned int magic = 0x77465044, bad_pid = 0, type = 2;
	unsigned __int64 handle = 1;

	TEST_START("generic AF_UNIX sockets cannot bind mux endpoints");
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "mux-scope-%lu", GetCurrentProcessId());
	client = socket(AF_UNIX, SOCK_STREAM, 0);
	ASSERT_INT_NE(client, -1);
	ASSERT_INT_EQ(bind(client, (struct sockaddr *)&addr, sizeof(addr)), -1);
	ASSERT_INT_EQ(errno, ENOTSUP);
	ASSERT_INT_EQ(close(client), 0);
	TEST_DONE();

	TEST_START("relay pipe endpoints are local and non-inheritable");
	ASSERT_INT_EQ(w32_mux_pipe(p), 0);
	for (i = 0; i < 2; i++) {
		DWORD flags, pid;
		HANDLE h = w32_fd_to_handle(p[i]);
		ASSERT_INT_NE(GetHandleInformation(h, &flags), 0);
		ASSERT_INT_EQ(flags & HANDLE_FLAG_INHERIT, 0);
		ASSERT_INT_NE(i == 0 ? GetNamedPipeServerProcessId(h, &pid) :
		    GetNamedPipeClientProcessId(h, &pid), 0);
		ASSERT_INT_EQ(pid, GetCurrentProcessId());
	}
	ASSERT_INT_EQ(close(p[0]), 0);
	ASSERT_INT_EQ(close(p[1]), 0);
	TEST_DONE();

	TEST_START("close completes pending relay reads");
	for (i = 0; i < 32; i++) {
		ASSERT_INT_EQ(w32_mux_pipe(p), 0);
		ASSERT_INT_EQ(fcntl(p[0], F_SETFL, O_NONBLOCK), 0);
		ASSERT_INT_EQ(read(p[0], &byte, 1), -1);
		ASSERT_INT_EQ(errno, EAGAIN);
		ASSERT_INT_EQ(close(p[0]), 0);
		ASSERT_INT_EQ(close(p[1]), 0);
		SleepEx(0, TRUE);
	}
	TEST_DONE();

	TEST_START("mux pipe path boundaries and absolute normalization");
	snprintf(path, sizeof(path), "mux-%lu/a/b-c", GetCurrentProcessId());
	snprintf(other, sizeof(other), "mux-%lu/a-b/c", GetCurrentProcessId());
	listener = mux_test_bind(path);
	second = mux_test_bind(other);
	ASSERT_INT_EQ(close(second), 0);
	ASSERT_INT_EQ(close(listener), 0);

	snprintf(path, sizeof(path), "mux-%lu-ctl", GetCurrentProcessId());
	ASSERT_INT_NE(GetFullPathNameA(path, sizeof(absolute), absolute, NULL), 0);
	listener = mux_test_bind(path);
	ASSERT_INT_EQ(listen(listener, 1), 0);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strlcpy(addr.sun_path, absolute, sizeof(addr.sun_path));
	client = w32_mux_socket(1000);
	ASSERT_INT_NE(client, -1);
	ASSERT_INT_EQ(connect(client, (struct sockaddr *)&addr, sizeof(addr)), 0);
	peer = accept(listener, NULL, NULL);
	ASSERT_INT_NE(peer, -1);
	ASSERT_INT_EQ(getpeereid(client, &uid, &gid), 0);
	ASSERT_INT_EQ(uid, geteuid());
	ASSERT_INT_EQ(getpeereid(peer, &uid, &gid), 0);
	TEST_DONE();

	TEST_START("descriptor offer must belong to the pinned control process");
	{
		wchar_t shell[MAX_PATH], commandline[256];
		STARTUPINFOW si = { sizeof(si) };
		PROCESS_INFORMATION pi = { 0 };
		snprintf(other, sizeof(other), "\\\\.\\pipe\\openssh-offer-test-%lu",
		    GetCurrentProcessId());
		second = w32_mux_listener(other);
		ASSERT_INT_NE(second, -1);
		ASSERT_INT_NE(GetSystemDirectoryW(shell, MAX_PATH), 0);
		wcscat_s(shell, MAX_PATH, L"\\cmd.exe");
		swprintf_s(commandline, 256, L"cmd /d /q /c set /p reply=<%hs", other);
		ASSERT_INT_NE(CreateProcessW(shell, commandline, NULL, NULL, FALSE,
		    CREATE_NO_WINDOW, NULL, NULL, &si, &pi), 0);
		CloseHandle(pi.hThread);
		time_val.tv_sec = 5;
		time_val.tv_usec = 0;
		FD_ZERO(&read_set);
		FD_SET(second, &read_set);
		ASSERT_INT_EQ(select(second + 1, &read_set, NULL, NULL, &time_val), 1);
		received = accept(second, NULL, NULL);
		ASSERT_INT_NE(received, -1);
		ASSERT_INT_EQ(w32_mux_authenticate(client, (intptr_t)pi.hProcess), -1);
		ASSERT_INT_EQ(errno, EPERM);
		ASSERT_INT_EQ(w32_mux_authenticate(client, (intptr_t)GetCurrentProcess()), 0);
		ASSERT_INT_EQ(w32_mux_same_peer(peer, received), -1);
		ASSERT_INT_EQ(errno, EPERM);
		ASSERT_INT_EQ(write(received, "ok\r\n", 4), 4);
		ASSERT_INT_EQ(close(received), 0);
		ASSERT_INT_EQ(close(second), 0);
		ASSERT_INT_EQ(WaitForSingleObject(pi.hProcess, 5000), WAIT_OBJECT_0);
		CloseHandle(pi.hProcess);
	}
	TEST_DONE();

	TEST_START("stopped mux listener respects the connection deadline");
	ASSERT_INT_EQ(close(listener), 0);
	second = w32_mux_socket(100);
	ASSERT_INT_NE(second, -1);
	{
		ULONGLONG start = GetTickCount64();
		ASSERT_INT_EQ(connect(second, (struct sockaddr *)&addr, sizeof(addr)), -1);
		ASSERT_INT_EQ(errno, ETIMEDOUT);
		ASSERT_INT_LT(GetTickCount64() - start, 2000);
	}
	ASSERT_INT_EQ(close(second), 0);
	TEST_DONE();

	mux_output_tests(client, peer);

	TEST_START("mux descriptor transfer and forged sender rejection");
	ASSERT_INT_EQ(w32_mux_pipe(p), 0);
	ASSERT_INT_EQ(mm_send_fd(client, p[0]), 0);
	received = mm_receive_fd(peer);
	ASSERT_INT_NE(received, -1);
	ASSERT_INT_EQ(write(p[1], "x", 1), 1);
	ASSERT_INT_EQ(read(received, &byte, 1), 1);
	ASSERT_CHAR_EQ(byte, 'x');
	ASSERT_INT_EQ(close(received), 0);
	ASSERT_INT_EQ(close(p[0]), 0);
	ASSERT_INT_EQ(close(p[1]), 0);
	memcpy(invalid, &magic, 4);
	memcpy(invalid + 4, &bad_pid, 4);
	memcpy(invalid + 8, &handle, 8);
	memcpy(invalid + 16, &type, 4);
	ASSERT_INT_EQ(write(client, invalid, sizeof(invalid)), sizeof(invalid));
	ASSERT_INT_EQ(mm_receive_fd(peer), -1);
	ASSERT_INT_EQ(errno, EPERM);
	ASSERT_INT_EQ(close(peer), 0);
	ASSERT_INT_EQ(close(client), 0);
	TEST_DONE();

	TEST_START("mux endpoint cleanup preserves filesystem data");
	sentinel = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
	ASSERT_INT_NE(sentinel, -1);
	ASSERT_INT_EQ(write(sentinel, "s", 1), 1);
	listener = mux_test_bind(path);
	ASSERT_INT_EQ(listen(listener, 1), 0);
	ASSERT_INT_EQ(close(listener), 0);
	ASSERT_INT_EQ(unix_unlink(path), 0);
	ASSERT_INT_EQ(lseek(sentinel, 0, SEEK_SET), 0);
	ASSERT_INT_EQ(read(sentinel, &byte, 1), 1);
	ASSERT_CHAR_EQ(byte, 's');
	ASSERT_INT_EQ(getpeereid(sentinel, &uid, &gid), -1);
	ASSERT_INT_EQ(close(sentinel), 0);
	ASSERT_INT_EQ(unlink(path), 0);
	TEST_DONE();

	TEST_START("mux identical relative paths in different working directories");
	{
		wchar_t cwd[PATH_MAX];
		/* w32_getcwd lowercases; preserve the case used by path hashing. */
		ASSERT_INT_NE(GetCurrentDirectoryW(PATH_MAX, cwd), 0);
		listener = mux_test_bind(path);
		ASSERT_INT_EQ(chdir(".."), 0);
		second = mux_test_bind(path);
		ASSERT_INT_NE(SetCurrentDirectoryW(cwd), 0);
		ASSERT_INT_EQ(close(second), 0);
		ASSERT_INT_EQ(close(listener), 0);
	}
	TEST_DONE();

	TEST_START("mux pending listener cancellation and reconnect");
	for (i = 0; i < 100; i++) {
		listener = mux_test_bind(path);
		ASSERT_INT_EQ(listen(listener, 1), 0);
		if (i & 1) {
			client = w32_mux_socket(1000);
			ASSERT_INT_NE(client, -1);
			ASSERT_INT_EQ(connect(client, (struct sockaddr *)&addr,
			    sizeof(addr)), 0);
			ASSERT_INT_EQ(close(client), 0);
		}
		ASSERT_INT_EQ(close(listener), 0);
	}
	TEST_DONE();

	TEST_START("mux relay shutdown cancels a backpressured pipe write");
	{
		char buf[65536] = { 0 };
		ULONGLONG started;
		ASSERT_INT_EQ(w32_mux_pipe(p), 0);
		ASSERT_INT_EQ(fcntl(p[1], F_SETFL, O_NONBLOCK), 0);
		ASSERT_INT_EQ(write(p[1], buf, sizeof(buf)), sizeof(buf));
		ASSERT_INT_EQ(w32_close_mux_pipe(p[1], 0), 1);
		started = GetTickCount64();
		ASSERT_INT_EQ(w32_close_mux_pipe(p[1], 1), 0);
		ASSERT_INT_LT(GetTickCount64() - started, 2000);
		ASSERT_INT_EQ(close(p[0]), 0);
	}
	TEST_DONE();
}

void
socket_tests()
{
	socket_fd_tests();
	socket_blocking_io_tests();
	socket_nonblocking_io_tests();
	socket_select_tests();
	socket_typical_ssh_payload_tests();
	mux_restricted_writer_test();
	mux_other_logon_test();
	mux_token_policy_test();
	mux_identification_test();
	mux_pipe_tests();
}
