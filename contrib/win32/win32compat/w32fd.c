/*
* Author: Manoj Ampalam <manoj.ampalam@microsoft.com>
*
* Implementation of POSIX APIs
*
* Copyright (c) 2015 Microsoft Corp.
* All rights reserved
*
* Microsoft openssh win32 port
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions
* are met:
*
* 1. Redistributions of source code must retain the above copyright
* notice, this list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright
* notice, this list of conditions and the following disclaimer in the
* documentation and/or other materials provided with the distribution.
*
* THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
* IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
* OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
* IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
* INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
* NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
* DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
* THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
* (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
* THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
#include "inc\sys\socket.h"
#include "inc\sys\select.h"
#include "inc\sys\uio.h"
#include "inc\sys\time.h"
#include "inc\sys\types.h"
#include "inc\sys\stat.h"
#include "inc\unistd.h"
#include "inc\fcntl.h"
#include "inc\spawn.h"
#include "inc\sys\un.h"
#include "inc\utf.h"
#include "inc\stdio.h"
#include "inc\stdlib.h"

#include "w32fd.h"
#include "signal_internal.h"
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <assert.h>
#include <direct.h>
#include <winioctl.h>
#include "Shlwapi.h"
#include <sys\utime.h>
#include "misc_internal.h"
#include "debug.h"
#include "userenv.h"
#include <winternl.h>

NTSYSAPI NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);

/* FileModeInformation is public in the driver SDK, omitted from winternl.h. */
static BOOL
handle_io_type(HANDLE h, enum w32_io_type *type)
{
	IO_STATUS_BLOCK iosb;
	ULONG mode;

	if (NtQueryInformationFile(h, &iosb, &mode, sizeof(mode),
	    (FILE_INFORMATION_CLASS)16) != 0)
		return FALSE;
	/* FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT */
	*type = (mode & (0x10 | 0x20)) ? NONSOCK_SYNC_FD : NONSOCK_FD;
	return TRUE;
}

/* internal table that stores the fd to w32_io mapping*/
struct w32fd_table {
	w32_fd_set occupied;		/*bit map for tracking occipied table entries*/
	struct w32_io* w32_ios[MAX_FDS];/*array of references to mapped w32_io objects*/
};

/* mapping table*/
static struct w32fd_table fd_table;

/* main thread handle*/
HANDLE main_thread;

void fd_table_set(struct w32_io* pio, int index);

void fd_decode_state(char*);
#define POSIX_FD_STATE "c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE"
#define POSIX_CHROOTW L"c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_CHROOT"

/* __progname */
char* __progname = "";

/* __progdir */
char* __progdir = "";
wchar_t* __wprogdir = L"";

/* __progdata */
char* __progdata = "";
wchar_t* __wprogdata = L"";

/* initializes mapping table*/
static int
fd_table_initialize()
{
	struct w32_io *pio;
	HANDLE wh;
	char *stdio_mode_env = NULL;
	int stdio_mode = NONSOCK_SYNC_FD;
	size_t len = 0;

	_dupenv_s(&stdio_mode_env, &len, "OPENSSH_STDIO_MODE");
	if (stdio_mode_env != NULL) {
		if (strcmp(stdio_mode_env, "sock") == 0)
			stdio_mode = SOCK_FD;
		else if (strcmp(stdio_mode_env, "nonsock") == 0)
			stdio_mode = NONSOCK_FD;
		else if (strcmp(stdio_mode_env, "nonsock_sync") == 0)
			stdio_mode = NONSOCK_SYNC_FD;
		free(stdio_mode_env);
	}

	/* table entries representing std in, out and error*/
	DWORD wh_index[] = { STD_INPUT_HANDLE , STD_OUTPUT_HANDLE , STD_ERROR_HANDLE };
	int fd_num = 0;

	memset(&fd_table, 0, sizeof(fd_table));

	/* prepare std io fds */
	for (fd_num = STDIN_FILENO; fd_num <= STDERR_FILENO; fd_num++) {
		wh  = GetStdHandle(wh_index[fd_num]);
		if (wh != NULL && wh != INVALID_HANDLE_VALUE) {
			pio = malloc(sizeof(struct w32_io));
			if (!pio) {
				errno = ENOMEM;
				return -1;
			}
			memset(pio, 0, sizeof(struct w32_io));
			pio->type = stdio_mode;
			pio->handle = wh;
			fd_table_set(pio, fd_num);
		}
	}


	/* decode fd state if any */
	{
		char *posix_fd_state;

		/*TODO - validate parent process - to accomodate these scenarios -
		* A posix parent process launches a regular process that inturn launches a posix child process
		* In this case the posix child process may misinterpret POSIX_FD_STATE set by grand parent
		*/

		if ((_dupenv_s(&posix_fd_state, NULL, POSIX_FD_STATE) == 0) && (NULL != posix_fd_state)) {
			fd_decode_state(posix_fd_state);
			free(posix_fd_state);
			_putenv_s(POSIX_FD_STATE, "");
		}
	}

	/* External launchers may supply different native modes for each stream. */
	for (fd_num = 0; fd_num <= STDERR_FILENO; fd_num++) {
		pio = fd_table.w32_ios[fd_num];
		if (pio == NULL || pio->type == SOCK_FD)
			continue;
		if (FILETYPE(pio) == FILE_TYPE_DISK) {
			handle_io_type(pio->handle, &pio->type);
			pio->stdio_disk = pio->type == NONSOCK_FD;
		}
		/* STARTUPINFO may repeat a HANDLE for 2>&1. Give each closable
		 * fd its own reference before stdout can be replaced by NUL.
		 * Console handles are borrowed by syncio_close(). */
		for (int j = 0; j < fd_num; j++) {
			struct w32_io *prev = fd_table.w32_ios[j];
			HANDLE copy;
			DWORD flags;
			if (prev == NULL || pio->handle != prev->handle ||
			    w32_handle_is_console(pio->handle))
				continue;
			if (!GetHandleInformation(pio->handle, &flags) ||
			    !DuplicateHandle(GetCurrentProcess(), pio->handle,
			    GetCurrentProcess(), &copy, 0, flags & HANDLE_FLAG_INHERIT,
			    DUPLICATE_SAME_ACCESS) ||
			    !SetStdHandle(wh_index[fd_num], copy))
				fatal("cannot duplicate shared standard handle");
			pio->handle = copy;
			break;
		}
	}

	/* decode chroot if any */
	{
		_wdupenv_s(&chroot_pathw, NULL, POSIX_CHROOTW);
		if (chroot_pathw != NULL) {
			if ((chroot_path = utf16_to_utf8(chroot_pathw)) == NULL)
				return -1;
			chroot_path_len = (int) strlen(chroot_path);
		}
	}

	return 0;
}

/* get a free slot in mapping table with least index*/
static int
fd_table_get_min_index()
{
	int min_index = 0;
	unsigned char* bitmap = fd_table.occupied.bitmap;
	unsigned char tmp;

	while (*bitmap == 0xff) {
		bitmap++;
		min_index += 8;
		if (min_index >= MAX_FDS) {
			errno = EMFILE;
			debug3("ERROR: MAX_FDS limit reached");
			return -1;
		}
	}

	tmp = *bitmap;
	while (tmp & 0x80) {
		tmp <<= 1;
		min_index++;
	}

	return min_index;
}

/* maps pio to fd (specified by index)*/
static void
fd_table_set(struct w32_io* pio, int index)
{
	fd_table.w32_ios[index] = pio;
	pio->table_index = index;
	assert(pio->type != UNKNOWN_FD);
	FD_SET(index, &(fd_table.occupied));
}

/* removes entry at index from mapping table*/
static void
fd_table_clear(int index)
{
	fd_table.w32_ios[index] = NULL;
	FD_CLR(index, &(fd_table.occupied));
}

void 
init_prog_paths()
{
	wchar_t* wpgmptr;
	static int processed = 0;

	if (processed)
		return;

	if (_get_wpgmptr(&wpgmptr) != 0)
		fatal("unable to retrieve wpgmptr");

	if ((__wprogdir = _wcsdup(wpgmptr)) == NULL ||
	    (__progdir = utf16_to_utf8(__wprogdir)) == NULL)
		fatal("%s out of memory", __func__);

	__progname = strrchr(__progdir, '\\') + 1;
	/* TODO: retain trailing \ at the end of progdir* variants ? */
	*(strrchr(__progdir, '\\')) = '\0';
	*(wcsrchr(__wprogdir, L'\\')) = L'\0';

	/* strip .exe off __progname */
	*(__progname + strlen(__progname) - 4) = '\0';

	/* get %programdata% value */
	size_t len = 0;
	_dupenv_s(&__progdata, &len, "ProgramData");

	if (!__progdata)
		fatal("couldn't find ProgramData environment variable");

	if(!(__wprogdata = utf8_to_utf16(__progdata)))
		fatal("%s out of memory", __func__, __LINE__);

	processed = 1;
}

void
w32posix_initialize()
{
	init_prog_paths();
	if ((fd_table_initialize() != 0) || (socketio_initialize() != 0))
		debug_assert_internal();
	main_thread = OpenThread(THREAD_SET_CONTEXT | SYNCHRONIZE, FALSE, GetCurrentThreadId());
	if (main_thread == NULL || 
	    sw_initialize() != 0 ) {
		debug_assert_internal();
		fatal("failed to initialize w32posix wrapper");
	}
}

void
w32posix_done()
{
	socketio_done();
}

/* Check if the corresponding fd is set blocking */
BOOL
w32_io_is_blocking(struct w32_io* pio)
{
	return (pio->fd_status_flags & O_NONBLOCK) ? FALSE : TRUE;
}

/*
* Check if io is ready/available. This function is primarily used by select()
* as it decides on what fds can be set.
*/
BOOL
w32_io_is_io_available(struct w32_io* pio, BOOL rd)
{
	if (pio->stdio_disk)
		return TRUE;
	if (pio->type == SOCK_FD)
		return socketio_is_io_available(pio, rd);
	else if (pio->internal.state == SOCK_LISTENING)
		/* listening AF_UNIX socket emulated over named pipes */
		return rd ? fileio_afunix_listener_ready(pio) : FALSE;
	else
		return fileio_is_io_available(pio, rd);
}

void
w32_io_on_select(struct w32_io* pio, BOOL rd)
{
	if (pio->stdio_disk)
		return;
	if ((pio->type == SOCK_FD))
		socketio_on_select(pio, rd);
	else if (pio->internal.state == SOCK_LISTENING)
		/* ConnectNamedPipe is already pending; nothing to initiate */
		return;
	else
		fileio_on_select(pio, rd);
}

#define CHECK_FD(fd) do {							\
	errno = 0;                                                              \
	if ((fd < 0) || (fd > MAX_FDS - 1) || fd_table.w32_ios[fd] == NULL) {   \
		errno = EBADF;                                                  \
		debug3("%s ERROR: bad fd: %d", __FUNCTION__, fd);                \
		return -1;                                                      \
	}                                                                       \
} while (0)

#define CHECK_SOCK_IO(pio) do {                                             \
	errno = 0;                                                          \
	if (pio->type != SOCK_FD) {                                         \
		errno = ENOTSOCK;                                           \
		debug3("%s ERROR: not sock :%d", __FUNCTION__, pio->type);   \
		return -1;                                                  \
	}                                                                   \
} while (0)

int
w32_socket(int domain, int type, int protocol)
{
	int min_index = fd_table_get_min_index();
	struct w32_io* pio = NULL;

	errno = 0;
	if (min_index == -1)
		return -1;
	
	if (domain == AF_UNIX && type == SOCK_STREAM) {
		pio = fileio_afunix_socket();		
		if (pio == NULL)
			return -1;
		pio->type = NONSOCK_FD;
	} else {
		pio = socketio_socket(domain, type, protocol);
		if (pio == NULL)
			return -1;
		pio->type = SOCK_FD;
	}	

	fd_table_set(pio, min_index);
	debug4("socket:%d, socktype:%d, io:%p, fd:%d ", pio->sock, type, pio, min_index);
	return min_index;
}

/* Use a separate entry point: agent and forwarding sockets retain their
 * native pipe-name connect semantics and cannot create mux listeners. */
int
w32_mux_socket(int timeout_ms)
{
	int fd = w32_socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd != -1) {
		fd_table.w32_ios[fd]->mux_timeout_ms = timeout_ms > 0 ? timeout_ms : 1000;
		fd_table.w32_ios[fd]->fd_flags = FD_CLOEXEC;
	}
	return fd;
}

int
w32_mux_listener(const char *path)
{
	int fd, saved_errno;
	if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if ((fd = w32_mux_socket(0)) == -1)
		return -1;
	if (fileio_afunix_bind(fd_table.w32_ios[fd], path) == 0 &&
	    fileio_afunix_listen(fd_table.w32_ios[fd], 64) == 0)
		return fd;
	saved_errno = errno;
	w32_close(fd);
	errno = saved_errno;
	return -1;
}

int
w32_accept(int fd, struct sockaddr* addr, int* addrlen)
{
	CHECK_FD(fd);
	int min_index = fd_table_get_min_index();
	struct w32_io* pio = NULL;

	if (min_index == -1)
		return -1;

	if (fd_table.w32_ios[fd]->type == NONSOCK_FD) {
		struct w32_io* listener = fd_table.w32_ios[fd];

		if (listener->internal.state != SOCK_LISTENING ||
		    WINHANDLE(listener) == 0) {
			errno = EINVAL;
			return -1;
		}

		while (!fileio_afunix_listener_ready(listener)) {
			if (!w32_io_is_blocking(listener)) {
				errno = EAGAIN;
				return -1;
			}
			if (wait_for_any_event(&listener->read_overlapped.hEvent,
			    1, INFINITE) == -1)
				return -1;
		}

		if ((pio = fileio_afunix_accept(listener)) == NULL)
			return -1;

		fd_table_set(pio, min_index);
		if (addr && addrlen)
			memset(addr, 0, *addrlen);
		debug4("afunix accept - handle:%p, io:%p, fd:%d", pio->handle, pio, min_index);
		return min_index;
	}

	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	pio = socketio_accept(fd_table.w32_ios[fd], addr, addrlen);
	if (!pio)
		return -1;

	pio->type = SOCK_FD;
	fd_table_set(pio, min_index);
	debug4("socket:%d, io:%p, fd:%d ", pio->sock, pio, min_index);
	return min_index;
}

int
w32_setsockopt(int fd, int level, int optname, const void* optval, int optlen)
{
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_setsockopt(fd_table.w32_ios[fd], level, optname, (const char*)optval, optlen);
}

int
w32_getsockopt(int fd, int level, int optname, void* optval, int* optlen)
{
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_getsockopt(fd_table.w32_ios[fd], level, optname, (char*)optval, optlen);
}

int
w32_getsockname(int fd, struct sockaddr* name, int* namelen)
{
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_getsockname(fd_table.w32_ios[fd], name, namelen);
}

int
w32_getpeername(int fd, struct sockaddr* name, int* namelen)
{
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_getpeername(fd_table.w32_ios[fd], name, namelen);
}

int
w32_listen(int fd, int backlog)
{
	CHECK_FD(fd);
	if (fd_table.w32_ios[fd]->type == NONSOCK_FD)
		return fileio_afunix_listen(fd_table.w32_ios[fd], backlog);

	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_listen(fd_table.w32_ios[fd], backlog);
}

int
w32_bind(int fd, const struct sockaddr *name, int namelen)
{
	CHECK_FD(fd);
	if (fd_table.w32_ios[fd]->type == NONSOCK_FD) {
		struct sockaddr_un* addr = (struct sockaddr_un*)name;
		if (!fd_table.w32_ios[fd]->mux_timeout_ms) {
			errno = ENOTSUP;
			return -1;
		}
		return fileio_afunix_bind(fd_table.w32_ios[fd], addr->sun_path);
	}

	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_bind(fd_table.w32_ios[fd], name, namelen);
}

int
w32_connect(int fd, const struct sockaddr* name, int namelen)
{
	CHECK_FD(fd);

	if (fd_table.w32_ios[fd]->type == NONSOCK_FD) {
		struct sockaddr_un* addr = (struct sockaddr_un*)name;
		return fileio_connect(fd_table.w32_ios[fd], addr->sun_path);
	}

	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_connect(fd_table.w32_ios[fd], name, namelen);
}

int
w32_recv(int fd, void *buf, size_t len, int flags)
{
	CHECK_FD(fd);

	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_recv(fd_table.w32_ios[fd], buf, len, flags);
}

int
w32_send(int fd, const void *buf, size_t len, int flags)
{
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_send(fd_table.w32_ios[fd], buf, len, flags);
}


int
w32_shutdown(int fd, int how)
{
	debug4("shutdown - fd:%d how:%d", fd, how);
	CHECK_FD(fd);
	CHECK_SOCK_IO(fd_table.w32_ios[fd]);
	return socketio_shutdown(fd_table.w32_ios[fd], how);
}

int
w32_socketpair(int domain, int type, int protocol, int sv[2])
{
	int p0, p1;
	struct w32_io* pio[2];

	errno = 0;
	p0 = fd_table_get_min_index();
	if (p0 == -1)
		return -1;

	/*temporarily set occupied bit*/
	FD_SET(p0, &fd_table.occupied);
	p1 = fd_table_get_min_index();
	FD_CLR(p0, &fd_table.occupied);
	if (p1 == -1)
		return -1;

	if (-1 == fileio_pipe(pio, 1, PIPE_ORDINARY))
		return -1;

	pio[0]->type = NONSOCK_FD;
	pio[1]->type = NONSOCK_FD;
	fd_table_set(pio[0], p0);
	fd_table_set(pio[1], p1);
	sv[0] = p0;
	sv[1] = p1;
	debug4("socketpair - r-h:%d,io:%p,fd:%d  w-h:%d,io:%p,fd:%d",
		pio[0]->handle, pio[0], p0, pio[1]->handle, pio[1], p1);

	return 0;
}


static int
make_pipe(int *pfds, enum w32_pipe_kind kind)
{
	int read_index, write_index;
	struct w32_io* pio[2];

	errno = 0;
	read_index = fd_table_get_min_index();
	if (read_index == -1)
		return -1;

	/*temporarily set occupied bit*/
	FD_SET(read_index, &fd_table.occupied);
	write_index = fd_table_get_min_index();
	FD_CLR(read_index, &fd_table.occupied);
	if (write_index == -1)
		return -1;

	if (-1 == fileio_pipe(pio, 0, kind))
		return -1;

	pio[0]->type = NONSOCK_FD;
	pio[1]->type = kind == PIPE_PROXY_STDERR ? NONSOCK_SYNC_FD : NONSOCK_FD;
	if (kind != PIPE_ORDINARY)
		pio[0]->fd_flags = pio[1]->fd_flags = FD_CLOEXEC;
	fd_table_set(pio[0], read_index);
	fd_table_set(pio[1], write_index);
	pfds[0] = read_index;
	pfds[1] = write_index;
	debug4("pipe - r-h:%d,io:%p,fd:%d  w-h:%d,io:%p,fd:%d",
		pio[0]->handle, pio[0], read_index, pio[1]->handle, pio[1], write_index);
	
	return 0;
}

int
w32_pipe(int *pfds)
{
	return make_pipe(pfds, PIPE_ORDINARY);
}

int
w32_mux_pipe(int *pfds)
{
	return make_pipe(pfds, PIPE_MUX_RELAY);
}

int
w32_open(const char *pathname, int flags, ... /* arg */)
{
	int min_index = fd_table_get_min_index();
	struct w32_io* pio;
	va_list valist;
	mode_t mode = 0;

	errno = 0;
	if (min_index == -1)
		return -1;
	if (flags & O_CREAT) {
		va_start(valist, flags);
		mode = va_arg(valist, mode_t);
		va_end(valist);
	}

	pio = fileio_open(pathname, flags, mode);
	
	if (pio == NULL)
		return -1;

	pio->type = NONSOCK_FD;
	fd_table_set(pio, min_index);
	debug4("open - handle:%p, io:%p, fd:%d", pio->handle, pio, min_index);
	debug5("open - path:%s", pathname);
	return min_index;
}

static DWORD
finish_redirected_io(HANDLE h, BOOL ok, OVERLAPPED *ov, HANDLE cancel,
    DWORD timeout, DWORD *n)
{
	HANDLE waits[] = { (HANDLE)((uintptr_t)ov->hEvent & ~(uintptr_t)1), cancel };
	DWORD error, wait = WAIT_OBJECT_0;

	if (ok)
		return ERROR_SUCCESS;
	if ((error = GetLastError()) != ERROR_IO_PENDING)
		return error;
	if (cancel || timeout != INFINITE) {
		wait = WaitForMultipleObjects(cancel ? 2 : 1, waits, FALSE, timeout);
		if (wait != WAIT_OBJECT_0)
			CancelIoEx(h, ov);
	}
	if (GetOverlappedResult(h, ov, n, TRUE))
		return ERROR_SUCCESS;
	error = GetLastError();
	return wait == WAIT_TIMEOUT && error == ERROR_OPERATION_ABORTED ?
	    ERROR_TIMEOUT : error;
}

/* Serialize cursor updates by independent ssh processes that inherited the
 * same file. A one-byte lock beyond EOF does not change its length. Bound
 * contention with other applications that may lock the whole file. */
static DWORD
stdio_position_lock(HANDLE h, HANDLE event, BOOL acquire, HANDLE cancel)
{
	OVERLAPPED ov = { 0 };
	DWORD ignored;
	BOOL ok;

	ov.hEvent = (HANDLE)((uintptr_t)event | 1);
	ov.OffsetHigh = 0x7fffffff;
	ov.Offset = 0xfffffffe;
	ok = acquire ? LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov) :
	    UnlockFileEx(h, 0, 1, 0, &ov);
	return finish_redirected_io(h, ok, &ov, cancel, acquire ? 15000 : INFINITE, &ignored);
}

static ACCESS_MASK
handle_file_access(HANDLE h)
{
	IO_STATUS_BLOCK iosb;
	ACCESS_MASK access;

	/* FileAccessInformation reports the rights on this particular handle. */
	return NtQueryInformationFile(h, &iosb, &access, sizeof(access),
	    (FILE_INFORMATION_CLASS)8) == 0 ? access : 0;
}

static DWORD
redirected_io(HANDLE h, BOOL disk, BOOL writing, void *buf, DWORD len,
    HANDLE cancel, DWORD *n)
{
	OVERLAPPED ov = { 0 };
	HANDLE event;
	LARGE_INTEGER zero = { 0 }, pos;
	DWORD error = ERROR_SUCCESS, unlock_error;
	BOOL ok;

	*n = 0;
	if ((event = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL)
		return GetLastError();
	/* The launcher may have associated this file with its completion port.
	 * Deliver this operation only to our event, never to its dispatcher. */
	ov.hEvent = (HANDLE)((uintptr_t)event | 1);
	if (disk) {
		error = stdio_position_lock(h, event, TRUE, cancel);
		if (error == ERROR_ACCESS_DENIED && writing &&
		    (handle_file_access(h) & (FILE_APPEND_DATA | FILE_WRITE_DATA)) == FILE_APPEND_DATA) {
			/* Append-only handles cannot lock a range. The filesystem
			 * chooses EOF atomically for each write on such a handle. */
			ov.Offset = ov.OffsetHigh = MAXDWORD;
			disk = FALSE;
		} else if (error != ERROR_SUCCESS) {
			CloseHandle(event);
			return error;
		} else if (!SetFilePointerEx(h, zero, &pos, FILE_CURRENT)) {
			error = GetLastError();
			goto done;
		} else {
			ov.Offset = pos.LowPart;
			ov.OffsetHigh = (DWORD)pos.HighPart;
		}
	}
	ok = writing ? WriteFile(h, buf, len, n, &ov) : ReadFile(h, buf, len, n, &ov);
	if ((error = finish_redirected_io(h, ok, &ov, cancel, INFINITE, n)) != ERROR_SUCCESS) {
		if (!writing && error == ERROR_HANDLE_EOF)
			error = ERROR_SUCCESS;
	} else if (disk) {
		pos.QuadPart += *n;
		if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN))
			error = GetLastError();
	}
 done:
	if (disk) {
		unlock_error = stdio_position_lock(h, event, FALSE, NULL);
		if (!error)
			error = unlock_error;
	}
	CloseHandle(event);
	return error;
}

static int
stdio_disk_io(struct w32_io *pio, BOOL writing, void *buf, size_t len)
{
	DWORD n, error = redirected_io(pio->handle, TRUE, writing, buf,
	    (DWORD)min(len, INT_MAX), NULL, &n);
	if (error)
		errno = errno_from_Win32Error(error);
	return error ? -1 : (int)n;
}

int
w32_read(int fd, void *dst, size_t max)
{
	CHECK_FD(fd);
	if (fd_table.w32_ios[fd]->stdio_disk)
		return stdio_disk_io(fd_table.w32_ios[fd], FALSE, dst, max);
	if (fd_table.w32_ios[fd]->type == SOCK_FD)
		return socketio_recv(fd_table.w32_ios[fd], dst, max, 0);

	return fileio_read(fd_table.w32_ios[fd], dst, max);
}

BOOL
w32_handle_is_console(HANDLE h)
{
	DWORD mode, written;

	/* GetConsoleMode requires read access. CMD can open CONOUT$ write-only. */
	return h && GetFileType(h) == FILE_TYPE_CHAR &&
	    (GetConsoleMode(h, &mode) || WriteConsoleW(h, L"", 0, &written, NULL));
}

int
w32_mux_is_console(int fd)
{
	return w32_handle_is_console(w32_fd_to_handle(fd));
}

int
w32_mux_needs_relay(int fd)
{
	HANDLE h = w32_fd_to_handle(fd);
	return h && (fd_table.w32_ios[fd]->stdio_disk || w32_handle_is_console(h));
}

int
w32_mux_flush_console(int fd)
{
	CHECK_FD(fd);
	DWORD error = console_flush_utf8(fd_table.w32_ios[fd]);
	if (error)
		errno = errno_from_Win32Error(error);
	return error ? -1 : 0;
}

/* A mux channel must retain its buffer until Windows has actually written
 * it. Otherwise channel EOF can close a still-blocked output on the master
 * thread, and a passenger can exit before its last console write completes. */
int
w32_mux_write(int fd, const void *buf, size_t len)
{
	struct w32_io *pio;
	int n;

	CHECK_FD(fd);
	pio = fd_table.w32_ios[fd];
	if (len == 0)
		return 0;
	if (pio->stdio_disk)
		return stdio_disk_io(pio, TRUE, (void *)buf, len);
	if (!pio->mux_write_unreported) {
		n = fileio_write(pio, buf, len);
		if (n <= 0)
			return n;
		pio->mux_write_unreported = n;
	}
	if (pio->write_details.pending) {
		errno = EAGAIN;
		return -1;
	}
	if (pio->write_details.error ||
	    pio->mux_write_unreported <= pio->write_details.remaining) {
		DWORD error = pio->write_details.error;
		if (error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ||
		    error == ERROR_PIPE_NOT_CONNECTED)
			errno = EPIPE;
		else
			errno = error ? errno_from_Win32Error(error) : EIO;
		pio->write_details.error = 0;
		pio->mux_write_unreported = 0;
		return -1;
	}
	n = (int)min(len, pio->mux_write_unreported - pio->write_details.remaining);
	pio->mux_write_unreported -= n;
	if (pio->mux_write_unreported == pio->write_details.remaining)
		pio->mux_write_unreported = 0;
	return n;
}

int
w32_write(int fd, const void *buf, size_t max)
{
	CHECK_FD(fd);
	if (fd_table.w32_ios[fd]->stdio_disk)
		return stdio_disk_io(fd_table.w32_ios[fd], TRUE, (void *)buf, max);

	if (fd_table.w32_ios[fd]->type == SOCK_FD)
		return socketio_send(fd_table.w32_ios[fd], buf, max, 0);

	if (fd_table.w32_ios[fd]->mux_pipe_stdio)
		return w32_mux_write(fd, buf, max);
	return fileio_write_wrapper(fd_table.w32_ios[fd], buf, max);
}

int
w32_writev(int fd, const struct iovec *iov, int iovcnt)
{
	int written = 0;
	int i = 0;

	CHECK_FD(fd);
	for (i = 0; i < iovcnt; i++) {
		int ret = w32_write(fd, iov[i].iov_base, iov[i].iov_len);
		if (ret > 0)
			written += ret;
	}

	return written;
}

int
w32_fstat(int fd, struct w32_stat *buf)
{
	CHECK_FD(fd);
	return fileio_fstat(fd_table.w32_ios[fd], (struct _stat64*)buf);
}

int
w32_same_file(int fd1, int fd2)
{
	BY_HANDLE_FILE_INFORMATION info1, info2;
	HANDLE handle1, handle2;

	CHECK_FD(fd1);
	CHECK_FD(fd2);
	handle1 = WINHANDLE(fd_table.w32_ios[fd1]);
	handle2 = WINHANDLE(fd_table.w32_ios[fd2]);
	if (!GetFileInformationByHandle(handle1, &info1) ||
	    !GetFileInformationByHandle(handle2, &info2)) {
		errno = EIO;
		return -1;
	}
	if ((info1.nFileIndexHigh == 0 && info1.nFileIndexLow == 0) ||
	    (info2.nFileIndexHigh == 0 && info2.nFileIndexLow == 0)) {
		errno = EOPNOTSUPP;
		return -1;
	}
	return info1.dwVolumeSerialNumber == info2.dwVolumeSerialNumber &&
	    info1.nFileIndexHigh == info2.nFileIndexHigh &&
	    info1.nFileIndexLow == info2.nFileIndexLow;
}

long
w32_lseek(int fd, unsigned __int64 offset, int origin)
{
	CHECK_FD(fd);
	if (fd_table.w32_ios[fd]->stdio_disk) {
		LARGE_INTEGER pos;
		HANDLE h = fd_table.w32_ios[fd]->handle, event;
		DWORD error, unlock_error;
		pos.QuadPart = offset;
		if (origin != SEEK_SET) {
			errno = ENOTSUP;
			return -1;
		}
		if (!(event = CreateEventW(NULL, TRUE, FALSE, NULL)))
			error = GetLastError();
		else if ((error = stdio_position_lock(h, event, TRUE, NULL)) == ERROR_SUCCESS) {
			if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN))
				error = GetLastError();
			unlock_error = stdio_position_lock(h, event, FALSE, NULL);
			if (!error)
				error = unlock_error;
		}
		if (event)
			CloseHandle(event);
		if (error) {
			errno = errno_from_Win32Error(error);
			return -1;
		}
		return 0;
	}
	return fileio_lseek(fd_table.w32_ios[fd], offset, origin);
}

int
w32_isatty(int fd)
{
	struct w32_io* pio;
	if ((fd < 0) || (fd > MAX_FDS - 1) || fd_table.w32_ios[fd] == NULL) {
		errno = EBADF;
		return 0;
	}

	pio = fd_table.w32_ios[fd];
	if (FILETYPE(pio) == FILE_TYPE_CHAR)
		return 1;
	else {
		errno = EINVAL;
		return 0;
	}
}

FILE*
w32_fdopen(int fd, const char *mode)
{
	errno = 0;
	if ((fd < 0) || (fd > MAX_FDS - 1) || fd_table.w32_ios[fd] == NULL) {
		errno = EBADF;
		debug3("fdopen - ERROR bad fd: %d", fd);
		return NULL;
	}
	return fileio_fdopen(fd_table.w32_ios[fd], mode);
}

/* Detached from the descriptor table, still owned by the completion APC.
 * Retry synchronous cancellation: the worker may not yet be in WriteFile. */
static struct w32_io *abandoned_writes;

static void
reap_abandoned_writes(void)
{
	struct w32_io **link = &abandoned_writes, *pio;

	while ((pio = *link) != NULL) {
		if (pio->write_details.pending) {
			if (pio->type == NONSOCK_SYNC_FD)
				CancelSynchronousIo(pio->write_overlapped.hEvent);
			else
				CancelIoEx(pio->handle, &pio->write_overlapped);
			link = &pio->next_abandoned;
		} else {
			*link = pio->next_abandoned;
			fileio_close(pio);
		}
	}
}

int
w32_close(int fd)
{
	struct w32_io* pio;
	int r;
	if ((fd < 0) || (fd > MAX_FDS - 1) || fd_table.w32_ios[fd] == NULL) {
		errno = EBADF;
		return -1;
	}

	pio = fd_table.w32_ios[fd];

	debug4("close - io:%p, type:%d, fd:%d, table_index:%d", pio, pio->type, fd,
		pio->table_index);
	
	if (pio->mux_pipe_stdio && pio->write_details.pending) {
		/* Completed writes are acknowledged before normal channel close.
		 * A pending write here belongs to a channel that was abandoned. */
		fd_table_clear(fd);
		pio->next_abandoned = abandoned_writes;
		abandoned_writes = pio;
		reap_abandoned_writes();
		return 0;
	}
	if (pio->type == SOCK_FD)
		r = socketio_close(pio);
	else
		r = fileio_close(pio);		

	fd_table_clear(fd);
	return r;
}

static int
w32_io_process_fd_flags(struct w32_io* pio, int flags)
{
	DWORD shi_flags;
	if (flags & ~FD_CLOEXEC) {
		debug3("fcntl - ERROR unsupported flags %d, io:%p", flags, pio);
		errno = ENOTSUP;
		return -1;
	}

	shi_flags = (flags & FD_CLOEXEC) ? 0 : HANDLE_FLAG_INHERIT;

	HANDLE h = WINHANDLE(pio);
	
	/*
	* Ignore if handle is not valid yet. It will not be valid for
	* UF_UNIX sockets that are not connected yet
	*/
	if (IS_VALID_HANDLE(h) && (SetHandleInformation(h, HANDLE_FLAG_INHERIT, shi_flags) == FALSE)) {
		debug3("fcntl - SetHandleInformation failed with error:%d, io:%p",
			GetLastError(), pio);
		errno = EOTHER;
		return -1;
	}

	pio->fd_flags = flags;
	return 0;
}

int
w32_fcntl(int fd, int cmd, ... /* arg */)
{
	va_list valist;
	va_start(valist, cmd);
	int ret = 0;

	CHECK_FD(fd);

	switch (cmd) {
	case F_GETFL:
		ret = fd_table.w32_ios[fd]->fd_status_flags;
		break;
	case F_SETFL:
		fd_table.w32_ios[fd]->fd_status_flags = va_arg(valist, int);
		ret = 0;
		break;
	case F_GETFD:
		ret = fd_table.w32_ios[fd]->fd_flags;
		break;
	case F_SETFD:
		ret = w32_io_process_fd_flags(fd_table.w32_ios[fd], va_arg(valist, int));
		break;
	case F_DUPFD:
		ret = dup(fd);
		break;
	default:
		errno = EINVAL;
		debug3("fcntl - ERROR not supported cmd:%d", cmd);
		ret = -1;
		break;
	}

	va_end(valist);
	return ret;
}

#define SELECT_EVENT_LIMIT 512
int
w32_select(int fds, w32_fd_set* readfds, w32_fd_set* writefds, w32_fd_set* exceptfds, const struct timeval *timeout)
{
	ULONGLONG ticks_start = GetTickCount64(), ticks_spent, timeout_ms = 0, time_rem = 0;
	w32_fd_set read_ready_fds, write_ready_fds;
	HANDLE events[SELECT_EVENT_LIMIT];
	int num_events = 0;
	int in_set_fds = 0, out_ready_fds = 0, i;

	errno = 0;
	/* TODO - the size of these can be reduced based on fds */
	memset(&read_ready_fds, 0, sizeof(w32_fd_set));
	memset(&write_ready_fds, 0, sizeof(w32_fd_set));

	if (timeout)
		timeout_ms = timeout->tv_sec * 1000 + timeout->tv_usec / 1000;

	if (fds > MAX_FDS) {
		errno = EINVAL;
		debug3("select - ERROR: invalid fds: %d", fds);
		return -1;
	}

	if (!readfds && !writefds) {
		errno = EINVAL;
		debug3("select - ERROR: null fd_sets");
		return -1;
	}

	/* TODO - see if this needs to be supported */
	if (exceptfds) {
		for (i = 0; i < fds; i++)
			FD_CLR(i, exceptfds);
	}

	if (readfds) {
		for (i = 0; i < fds; i++)
			if (FD_ISSET(i, readfds)) {
				CHECK_FD(i);
				in_set_fds++;
			}
	}

	if (writefds) {
		for (i = 0; i < fds; i++)
			if (FD_ISSET(i, writefds)) {
				CHECK_FD(i);
				in_set_fds++;
			}
	}

	/* if none of input fds are set return error */
	if (in_set_fds == 0) {
		errno = EINVAL;
		debug3("select - ERROR: empty fd_sets");
		return -1;
	}

	debug5("Total in fds:%d", in_set_fds);
	/*
	 * start async io on selected fds if needed and pick up any events
	 * that select needs to listen on
	 */
	for (int i = 0; i < fds; i++) {
		if (readfds && FD_ISSET(i, readfds)) {
			w32_io_on_select(fd_table.w32_ios[i], TRUE);
			/* listening sockets (TCP or AF_UNIX pipe) signal via event */
			if (fd_table.w32_ios[i]->internal.state == SOCK_LISTENING &&
			    fd_table.w32_ios[i]->read_overlapped.hEvent != NULL) {
				if (num_events == SELECT_EVENT_LIMIT) {
					debug3("select - ERROR: max #events breach");
					errno = ENOMEM;
					return -1;
				}
				events[num_events++] = fd_table.w32_ios[i]->read_overlapped.hEvent;
			}
		}

		if (writefds && FD_ISSET(i, writefds)) {
			w32_io_on_select(fd_table.w32_ios[i], FALSE);
			if ((fd_table.w32_ios[i]->type == SOCK_FD) &&
			    (fd_table.w32_ios[i]->internal.state == SOCK_CONNECTING)) {
				if (num_events == SELECT_EVENT_LIMIT) {
					debug3("select - ERROR: max #events reached for select");
					errno = ENOMEM;
					return -1;
				}
				events[num_events++] = fd_table.w32_ios[i]->write_overlapped.hEvent;
			}
		}
	}

	/* excute any scheduled APCs */
	if (0 != wait_for_any_event(NULL, 0, 0))
		return -1;

	reap_abandoned_writes();

	/* see if any io is ready */
	for (i = 0; i < fds; i++) {
		if (readfds && FD_ISSET(i, readfds)) {
			if (w32_io_is_io_available(fd_table.w32_ios[i], TRUE)) {
				FD_SET(i, &read_ready_fds);
				out_ready_fds++;
			}
		}

		if (writefds && FD_ISSET(i, writefds)) {
			if (w32_io_is_io_available(fd_table.w32_ios[i], FALSE)) {
				FD_SET(i, &write_ready_fds);
				out_ready_fds++;
			}
		}
	}

	/* timeout specified and both fields are 0 - polling mode*/
	/* proceed with further wait if not in polling mode*/
	if ((timeout == NULL) || (timeout_ms != 0))
		/* wait for io until any is ready */
		while (out_ready_fds == 0) {
			ticks_spent = GetTickCount64() - ticks_start;
			time_rem = 0;

			if (timeout != NULL) {
				if (timeout_ms < ticks_spent) {
					debug4("select - timing out");
					break;
				}
				time_rem = timeout_ms - (ticks_spent & 0xffffffff);
			}
			else
				time_rem = INFINITE;

			if (abandoned_writes)
				time_rem = min(time_rem, 50);
			if (0 != wait_for_any_event(events, num_events, (DWORD)time_rem))
				return -1;

			reap_abandoned_writes();
			/* check on fd status */
			out_ready_fds = 0;
			for (int i = 0; i < fds; i++) {
				if (readfds && FD_ISSET(i, readfds)) {
					if (w32_io_is_io_available(fd_table.w32_ios[i], TRUE)) {
						FD_SET(i, &read_ready_fds);
						out_ready_fds++;
					}
				}

				if (writefds && FD_ISSET(i, writefds)) {
					if (w32_io_is_io_available(fd_table.w32_ios[i], FALSE)) {
						FD_SET(i, &write_ready_fds);
						out_ready_fds++;
					}
				}
			}

			if (out_ready_fds == 0)
				debug5("select - wait ended without any IO completion, looping again");
		}

	/* clear out fds that are not ready yet */
	if (readfds)
		for (i = 0; i < fds; i++)
			if (FD_ISSET(i, readfds)) {
				if (FD_ISSET(i, &read_ready_fds)) {
					/* for connect() initiated sockets finish WSA connect process*/
					if ((fd_table.w32_ios[i]->type == SOCK_FD) &&
						((fd_table.w32_ios[i]->internal.state == SOCK_CONNECTING)))
						if (socketio_finish_connect(fd_table.w32_ios[i]) != 0) {
							/* async connect failed, error will be picked up by recv or send */
							errno = 0;
						}
				} else
					FD_CLR(i, readfds);
			}

	if (writefds)
		for (i = 0; i < fds; i++)
			if (FD_ISSET(i, writefds)) {
				if (FD_ISSET(i, &write_ready_fds)) {
					/* for connect() initiated sockets finish WSA connect process*/
					if ((fd_table.w32_ios[i]->type == SOCK_FD) &&
					    ((fd_table.w32_ios[i]->internal.state == SOCK_CONNECTING)))
						if (socketio_finish_connect(fd_table.w32_ios[i]) != 0) {
							/* async connect failed, error will be picked up by recv or send */
							errno = 0;
						}
				} else
					FD_CLR(i, writefds);
			}

	debug5("select - returning %d", out_ready_fds);
	return out_ready_fds;
}

static HANDLE
dup_handle(int fd) 
{
	HANDLE h = fd_table.w32_ios[fd]->handle;
	int is_sock = fd_table.w32_ios[fd]->type == SOCK_FD;

	if (is_sock) {
		SOCKET dup_sock;
		SOCKET sock = (SOCKET)h;
		WSAPROTOCOL_INFOW info;
		if (WSADuplicateSocketW(sock, GetCurrentProcessId(), &info) != 0) {
			errno = EOTHER;
			error("WSADuplicateSocket failed, WSALastError: %d", WSAGetLastError());
			return NULL;
		} 
		dup_sock = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
		if (dup_sock == INVALID_SOCKET) {
			errno = EOTHER;
			error("WSASocketW failed, WSALastError: %d", WSAGetLastError());
			return NULL;
		}
		return (HANDLE)dup_sock;
	}
	else {
		HANDLE dup_handle;
		if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup_handle, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
			errno = EOTHER;
			error("dup - ERROR: DuplicatedHandle() :%d", GetLastError());
			return NULL;
		}
		return dup_handle;
	}
}

int
w32_dup2(int oldfd, int newfd)
{
	struct w32_io* pio;
	CHECK_FD(oldfd);

	if (newfd < 0 || newfd >= MAX_FDS) {
		errno = EBADF;
		return -1;
	}
	if (oldfd == newfd)
		return newfd;

	pio = malloc(sizeof(struct w32_io));
	if (pio == NULL) {
		errno = ENOMEM;
		return -1;
	}

	memset(pio, 0, sizeof(struct w32_io));
	if ((pio->handle = dup_handle(oldfd)) == 0) {
		free(pio);
		return -1;
	}

	pio->type = fd_table.w32_ios[oldfd]->type;
	pio->stdio_disk = fd_table.w32_ios[oldfd]->stdio_disk;
	if (pio->type == SOCK_FD)
		pio->internal.state = SOCK_READY;

	/* Do not disturb the destination until duplication has succeeded. */
	if (fd_table.w32_ios[newfd])
		w32_close(newfd);
	fd_table_set(pio, newfd);
	return newfd;
}

int
w32_dup(int oldfd)
{
	int min_index;
	CHECK_FD(oldfd);

	if ((min_index = fd_table_get_min_index()) == -1)
		return -1;

	return w32_dup2(oldfd, min_index);
}



HANDLE
w32_fd_to_handle(int fd)
{
	if (fd < 0 || fd >= MAX_FDS || fd_table.w32_ios[fd] == NULL) {
		errno = EBADF;
		return NULL;
	}
	return fd_table.w32_ios[fd]->handle;
}

/* Relay pipes must not block close waiting for a master that stopped reading.
 * A non-forced close defers EOF until the last buffered write completes. */
int
w32_close_mux_pipe(int fd, int force)
{
	struct w32_io *pio;

	CHECK_FD(fd);
	pio = fd_table.w32_ios[fd];
	if (pio->type != NONSOCK_FD || FILETYPE(pio) != FILE_TYPE_PIPE) {
		errno = EINVAL;
		return -1;
	}
	if (!force && pio->write_details.pending)
		return 1;
	if (!CancelIoEx(pio->handle, NULL) && GetLastError() != ERROR_NOT_FOUND) {
		errno = errno_from_Win32Error(GetLastError());
		return -1;
	}
	/* ReadFileEx/WriteFileEx own pio until their completion APCs run. */
	while (pio->read_details.pending || pio->write_details.pending)
		SleepEx(INFINITE, TRUE);
	return w32_close(fd);
}

/* wraps a raw win32 handle in a new fd table entry */
static int
w32_allocate_fd_for_handle(HANDLE h, int type)
{
	int min_index = fd_table_get_min_index();
	struct w32_io* pio;

	if (min_index == -1)
		return -1;

	if ((pio = malloc(sizeof(struct w32_io))) == NULL) {
		errno = ENOMEM;
		return -1;
	}
	memset(pio, 0, sizeof(struct w32_io));
	pio->type = type;
	pio->handle = h;
	fd_table_set(pio, min_index);
	return min_index;
}

/* A persistent proxy can outlive the first passenger. Give it its own
 * stderr pipe: forward diagnostics during startup, then drain to EOF
 * without keeping the passenger's redirected stderr alive. */
struct output_relay {
	HANDLE worker, stop, detached, cancel, event, input, target;
	BOOL overlapped, disk;
	DWORD error;
};
static struct output_relay proxy_stderr;

int
w32_stdio_is_overlapped(int fd)
{
	struct w32_io *pio = fd_table.w32_ios[fd];
	enum w32_io_type mode;

	if (!pio || pio->type == SOCK_FD)
		return FALSE;
	if (FILETYPE(pio) == FILE_TYPE_DISK)
		return pio->stdio_disk;
	if (FILETYPE(pio) != FILE_TYPE_PIPE)
		return FALSE;
	mode = pio->type;
	handle_io_type(pio->handle, &mode);
	return mode == NONSOCK_FD;
}

/* A short-lived control command must finish its write before exiting.
 * External launchers may associate overlapped pipes with their own IOCP. */
int
w32_write_stdio(int fd, void *buf, size_t len)
{
	struct w32_io *pio;
	DWORD n, error = ERROR_SUCCESS;

	CHECK_FD(fd);
	pio = fd_table.w32_ios[fd];
	if (w32_handle_is_console(pio->handle))
		return w32_mux_write(fd, buf, len);
	if (w32_stdio_is_overlapped(fd))
		error = redirected_io(pio->handle, pio->stdio_disk, TRUE, buf,
		    (DWORD)min(len, INT_MAX), NULL, &n);
	else if (!WriteFile(pio->handle, buf, (DWORD)min(len, INT_MAX), &n, NULL))
		error = GetLastError();
	if (error)
		errno = errno_from_Win32Error(error);
	return error ? -1 : (int)n;
}

static DWORD WINAPI
relay_command_output(void *arg)
{
	struct output_relay *relay = arg;
	HANDLE input = relay->input, target = relay->target;
	BOOL overlapped = relay->overlapped, disk = relay->disk;
	HANDLE waits[] = { relay->event, relay->stop };
	OVERLAPPED ov = { 0 };
	DWORD len, off, n, remaining = MAXDWORD;
	char buf[4096];

	ov.hEvent = waits[0];
	for (;;) {
		/* Drain bytes produced before readiness, then discard subsequent
		 * output so a long-lived proxy can continue writing. */
		if (target && remaining == MAXDWORD &&
		    WaitForSingleObject(waits[1], 0) == WAIT_OBJECT_0 &&
		    !PeekNamedPipe(input, NULL, 0, NULL, &remaining, NULL))
			break;
		if (target && remaining == 0) {
			target = NULL;
			/* The owner can release relay after this signal. */
			SetEvent(relay->detached);
		}
		ResetEvent(ov.hEvent);
		if (!ReadFile(input, buf, target ? min(sizeof(buf), remaining) :
		    sizeof(buf), &len, &ov)) {
			if (GetLastError() != ERROR_IO_PENDING)
				break;
			if (target && remaining == MAXDWORD &&
			    WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0 + 1)
				CancelIoEx(input, &ov);
			if (!GetOverlappedResult(input, &ov, &len, TRUE)) {
				if (GetLastError() == ERROR_OPERATION_ABORTED)
					continue;
				break;
			}
		}
		if (!len)
			break;
		for (off = 0; target && off < len; off += n) {
			if (overlapped) {
				if ((relay->error = redirected_io(target, disk, TRUE,
				    buf + off, len - off, relay->cancel, &n)) != ERROR_SUCCESS)
					break;
			} else if (!WriteFile(target, buf + off, len - off, &n, NULL)) {
				relay->error = GetLastError();
				break;
			}
			if (!n) {
				relay->error = ERROR_WRITE_FAULT;
				break;
			}
		}
		if (target && off != len)
			remaining = 0; /* drain a surviving helper after a sink failure */
		else if (target && remaining != MAXDWORD)
			remaining -= len;
	}
	CloseHandle(input);
	CloseHandle(ov.hEvent);
	return 0;
}

static int
start_output_relay(struct output_relay *relay, int fd)
{
	int p[2];

	if (make_pipe(p, PIPE_PROXY_STDERR) == -1)
		return -1;
	/* The worker owns the overlapped read handle. The proxy receives an
	 * ordinary synchronous stderr. Neither needs the startup target later. */
	relay->target = w32_fd_to_handle(fd);
	relay->overlapped = w32_stdio_is_overlapped(fd);
	relay->disk = relay->target && fd_table.w32_ios[fd]->stdio_disk;
	if (!relay->target ||
	    !DuplicateHandle(GetCurrentProcess(), w32_fd_to_handle(p[0]),
	    GetCurrentProcess(), &relay->input, 0, FALSE, DUPLICATE_SAME_ACCESS) ||
	    !(relay->event = CreateEventW(NULL, TRUE, FALSE, NULL)) ||
	    !(relay->stop = CreateEventW(NULL, TRUE, FALSE, NULL)) ||
	    !(relay->detached = CreateEventW(NULL, TRUE, FALSE, NULL)) ||
	    !(relay->cancel = CreateEventW(NULL, TRUE, FALSE, NULL)) ||
	    !(relay->worker = CreateThread(NULL, 0, relay_command_output,
	    relay, 0, NULL))) {
		if (relay->input) CloseHandle(relay->input);
		if (relay->event) CloseHandle(relay->event);
		if (relay->stop) CloseHandle(relay->stop);
		if (relay->detached) CloseHandle(relay->detached);
		if (relay->cancel) CloseHandle(relay->cancel);
		w32_close(p[0]);
		w32_close(p[1]);
		return -1;
	}
	w32_close(p[0]);
	return p[1];
}

static DWORD
finish_output_relay(struct output_relay *relay, BOOL cancel_blocked)
{
	HANDLE events[] = { relay->worker, relay->detached };

	if (!relay->worker)
		return ERROR_SUCCESS;
	SetEvent(relay->stop);
	/* The stop event wakes the read. Interrupt a blocked diagnostic write
	 * if the passenger has stopped consuming its original stderr. */
	while (WaitForMultipleObjects(2, events, FALSE,
	    cancel_blocked ? 200 : INFINITE) == WAIT_TIMEOUT) {
		SetEvent(relay->cancel);
		CancelSynchronousIo(relay->worker);
	}
	CloseHandle(relay->cancel);
	CloseHandle(relay->stop);
	CloseHandle(relay->detached);
	CloseHandle(relay->worker);
	relay->worker = NULL;
	return relay->error;
}

int
w32_start_proxy_stderr(void)
{
	return start_output_relay(&proxy_stderr, STDERR_FILENO);
}

void
w32_finish_proxy_stderr(int startup_failed)
{
	if (proxy_stderr.worker && startup_failed)
		WaitForSingleObject(proxy_stderr.worker, 1000);
	(void)finish_output_relay(&proxy_stderr, TRUE);
}

/*
 * File descriptor passing over AF_UNIX (named pipe) sockets.
 * Windows has no SCM_RIGHTS: the sender transmits its pid and raw handle
 * value in-band; the receiver verifies the peer is the same Windows user
 * and pulls the handle across with DuplicateHandle. Used by ssh mux
 * (ControlMaster) to pass the mux client's stdio to the mux master.
 */
#define W32_FDPASS_MAGIC 0x77465044	/* "wFPD" */
#define W32_FDPASS_TIMEOUT_MS 15000

#pragma pack(push, 1)
struct w32_fdpass_msg {
	unsigned __int32 magic;
	unsigned __int32 pid;
	unsigned __int64 handle;
	unsigned __int32 type;	/* enum w32_io_type of sender's fd */
};
#pragma pack(pop)

static void *
fdpass_token_info(HANDLE token, TOKEN_INFORMATION_CLASS info_class)
{
	DWORD len = 0;
	void *info;

	if (GetTokenInformation(token, info_class, NULL, 0, &len) ||
	    GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
	    (info = malloc(len)) == NULL)
		return NULL;
	if (!GetTokenInformation(token, info_class, info, len, &len)) {
		free(info);
		return NULL;
	}
	return info;
}

/* An identification token can report TokenIsAppContainer == 0 even when
 * that answer is inconclusive. Require positive access to a private right
 * granted only to the master user. An AppContainer would also need a grant
 * to its package or a capability. No impersonation authority is needed. */
BOOL
w32_mux_user_access(HANDLE token, PSID user)
{
	struct {
		ACL acl;
		BYTE ace[sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
	} dacl;
	SECURITY_DESCRIPTOR sd;
	GENERIC_MAPPING mapping = { 1, 1, 1, 1 };
	PRIVILEGE_SET privileges;
	DWORD len = sizeof(privileges), granted;
	BOOL allowed;

	return InitializeAcl(&dacl.acl, sizeof(dacl), ACL_REVISION) &&
	    AddAccessAllowedAce(&dacl.acl, ACL_REVISION, 1, user) &&
	    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
	    SetSecurityDescriptorOwner(&sd, user, FALSE) &&
	    SetSecurityDescriptorGroup(&sd, user, FALSE) &&
	    SetSecurityDescriptorDacl(&sd, TRUE, &dacl.acl, FALSE) &&
	    AccessCheck(&sd, token, 1, &mapping, &privileges, &len,
	    &granted, &allowed) && allowed;
}

/* Take one snapshot per token for logon, SID attributes, restrictions and
 * available privileges. A different order fails closed, as before. */
static BOOL
mux_grants_match(const TOKEN_GROUPS_AND_PRIVILEGES *a,
    const TOKEN_GROUPS_AND_PRIVILEGES *b)
{
	if (a->RestrictedSidCount || b->RestrictedSidCount ||
	    memcmp(&a->AuthenticationId, &b->AuthenticationId, sizeof(LUID)) ||
	    a->SidCount != b->SidCount || a->PrivilegeCount != b->PrivilegeCount)
		return FALSE;
	for (DWORD i = 0; i < a->SidCount; i++)
		if (a->Sids[i].Attributes != b->Sids[i].Attributes ||
		    !EqualSid(a->Sids[i].Sid, b->Sids[i].Sid))
			return FALSE;
	for (DWORD i = 0; i < a->PrivilegeCount; i++)
		if (memcmp(&a->Privileges[i].Luid, &b->Privileges[i].Luid,
		    sizeof(LUID)) != 0)
			return FALSE;
	return TRUE;
}

/* A logon LUID identifies a logon, not a Terminal Services session. The
 * integrity label alone also omits UIAccess and mandatory policy flags. */
BOOL
w32_mux_read_token_policy(HANDLE token, struct w32_mux_token_policy *p)
{
	DWORD len;

	return GetTokenInformation(token, TokenSessionId, &p->session_id, sizeof(p->session_id), &len) &&
	    GetTokenInformation(token, TokenUIAccess, &p->ui_access, sizeof(p->ui_access), &len) &&
	    GetTokenInformation(token, TokenMandatoryPolicy, &p->mandatory, sizeof(p->mandatory), &len) &&
	    GetTokenInformation(token, TokenElevation, &p->elevation, sizeof(p->elevation), &len);
}

BOOL
w32_mux_token_has_policy(HANDLE token, const struct w32_mux_token_policy *expected)
{
	struct w32_mux_token_policy p;

	return w32_mux_read_token_policy(token, &p) &&
	    p.session_id == expected->session_id && p.ui_access == expected->ui_access &&
	    p.mandatory.Policy == expected->mandatory.Policy &&
	    p.elevation.TokenIsElevated == expected->elevation.TokenIsElevated;
}

BOOL
w32_mux_token_matches(HANDLE token, HANDLE self)
{
	HANDLE tokens[2] = { token, self };
	TOKEN_GROUPS_AND_PRIVILEGES *grants[2] = { NULL };
	TOKEN_USER *users[2] = { NULL };
	TOKEN_MANDATORY_LABEL *levels[2] = { NULL };
	struct w32_mux_token_policy policy;
	TOKEN_TYPE peer_type;
	DWORD len, container;
	BOOL ok = FALSE;

	/* self is the master's or passenger's process primary token. */
	if (!GetTokenInformation(token, TokenType, &peer_type, sizeof(peer_type), &len) ||
	    (peer_type != TokenPrimary && peer_type != TokenImpersonation) ||
	    !w32_mux_read_token_policy(self, &policy) || !w32_mux_token_has_policy(token, &policy))
		return FALSE;
	for (int i = 0; i < 2; i++) {
		if (!GetTokenInformation(tokens[i], TokenIsAppContainer, &container,
		    sizeof(container), &len) || container ||
		    (grants[i] = fdpass_token_info(tokens[i],
		    TokenGroupsAndPrivileges)) == NULL ||
		    (users[i] = fdpass_token_info(tokens[i], TokenUser)) == NULL ||
		    (levels[i] = fdpass_token_info(tokens[i], TokenIntegrityLevel)) == NULL)
			goto done;
	}
	ok = (peer_type == TokenPrimary || w32_mux_user_access(token, users[1]->User.Sid)) &&
	    EqualSid(users[0]->User.Sid, users[1]->User.Sid) &&
	    EqualSid(levels[0]->Label.Sid, levels[1]->Label.Sid) &&
	    mux_grants_match(grants[0], grants[1]);
done:
	for (int i = 0; i < 2; i++) {
		free(grants[i]);
		free(users[i]);
		free(levels[i]);
	}
	return ok;
}

int
w32_mux_authenticate(int fd, intptr_t expected_process)
{
	HANDLE proc = NULL, token = NULL, self = NULL;
	struct w32_io *pio;
	DWORD flags, pid, access = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
	BOOL ok = FALSE;

	CHECK_FD(fd);
	pio = fd_table.w32_ios[fd];
	if (!pio->mux_timeout_ms ||
	    !GetNamedPipeInfo(pio->handle, &flags, NULL, NULL, NULL))
		goto done;
	if (pio->mux_peer != NULL) {
		proc = pio->mux_peer;
		goto check_peer;
	}
	if (flags & PIPE_SERVER_END) {
		access |= PROCESS_DUP_HANDLE;
		if (!GetNamedPipeClientProcessId(pio->handle, &pid))
			goto done;
	} else if (!GetNamedPipeServerProcessId(pio->handle, &pid))
		goto done;
	if ((proc = OpenProcess(access, FALSE, pid)) == NULL ||
	    !OpenProcessToken(proc, TOKEN_QUERY, &token) ||
	    !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self) ||
	    !w32_mux_token_matches(token, self))
		goto done;
check_peer:
	/* Both handles pin their process objects throughout the comparison. */
	if (WaitForSingleObject(proc, 0) != WAIT_TIMEOUT ||
	    (expected_process && GetProcessId(proc) !=
	    GetProcessId((HANDLE)expected_process)))
		goto done;
	pio->mux_peer = proc;
	ok = TRUE;
done:
	if (self) CloseHandle(self);
	if (token) CloseHandle(token);
	if (!ok) {
		if (proc && proc != pio->mux_peer) CloseHandle(proc);
		errno = EPERM;
		return -1;
	}
	return 0;
}

/* The primary token alone does not describe an impersonating pipe client.
 * Check the pipe security context after reading data, before acting on it. */
int
w32_mux_check_writer(int fd)
{
	struct w32_io *pio;
	HANDLE token = NULL, self = NULL;
	BOOL ok = FALSE;

	CHECK_FD(fd);
	pio = fd_table.w32_ios[fd];
	/* This check belongs to the ssh main thread. Never replace an
	 * existing impersonation context and then revert it to self. */
	if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) ||
	    GetLastError() != ERROR_NO_TOKEN)
		goto done;
	if (pio->mux_peer == NULL ||
	    WaitForSingleObject(pio->mux_peer, 0) != WAIT_TIMEOUT ||
	    !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self) ||
	    !ImpersonateNamedPipeClient(pio->handle))
		goto done;
	ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token);
	if (!RevertToSelf())
		abort();
	ok = ok && w32_mux_token_matches(token, self);
done:
	if (self) CloseHandle(self);
	if (token) CloseHandle(token);
	if (!ok) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

/* A fresh descriptor offer must come from the still-live process pinned on
 * the control connection. Inheriting the control endpoint alone is insufficient. */
int
w32_mux_same_peer(int control, int offer)
{
	HANDLE pipe, peer;
	DWORD flags, pid;

	CHECK_FD(control);
	CHECK_FD(offer);
	peer = fd_table.w32_ios[control]->mux_peer;
	pipe = fd_table.w32_ios[offer]->handle;
	if (peer == NULL || !GetNamedPipeInfo(pipe, &flags, NULL, NULL, NULL) ||
	    !(flags & PIPE_SERVER_END ? GetNamedPipeClientProcessId(pipe, &pid) :
	    GetNamedPipeServerProcessId(pipe, &pid)) || pid != GetProcessId(peer) ||
	    WaitForSingleObject(peer, 0) != WAIT_TIMEOUT) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

/* read/write full buffer on possibly nonblocking fd, pumping APCs */
static int
fdpass_io(int sock, char* buf, int len, BOOL do_write)
{
	int done = 0, r;
	ULONGLONG deadline = GetTickCount64() + W32_FDPASS_TIMEOUT_MS;

	while (done < len) {
		r = do_write ? w32_write(sock, buf + done, len - done) :
		    w32_read(sock, buf + done, len - done);
		if (r > 0) {
			done += r;
			continue;
		}
		if (r == 0 && !do_write) {
			errno = EPIPE;
			return -1;
		}
		if (r < 0 && errno != EAGAIN && errno != EINTR)
			return -1;
		if (GetTickCount64() > deadline) {
			errno = ETIMEDOUT;
			return -1;
		}
		/* pump APCs so pending async io on sock can complete */
		if (wait_for_any_event(NULL, 0, 100) == -1 && errno != EINTR)
			return -1;
		errno = 0;
	}
	return 0;
}

/* Winsock sockets also report FILE_TYPE_PIPE. Require the underlying
 * named/anonymous pipe object on both sides of DuplicateHandle. */
static BOOL
mux_stdio_handle(HANDLE handle, DWORD *type)
{
	DWORD flags, pid;
	enum w32_io_type mode;

	*type = GetFileType(handle);
	if (*type == FILE_TYPE_DISK)
		return handle_io_type(handle, &mode) && mode == NONSOCK_SYNC_FD;
	return (*type == FILE_TYPE_PIPE &&
	    (GetNamedPipeInfo(handle, &flags, NULL, NULL, NULL) ||
	    /* Outbound-only server handles may lack FILE_READ_ATTRIBUTES. */
	    GetNamedPipeServerProcessId(handle, &pid))) ||
	    (*type == FILE_TYPE_CHAR && !w32_handle_is_console(handle));
}

int
w32_fdpass_send(int sock, int fd)
{
	struct w32_fdpass_msg msg;
	struct w32_io* pio;

	DWORD filetype;

	CHECK_FD(sock);
	CHECK_FD(fd);

	pio = fd_table.w32_ios[fd];
	if (pio->type == SOCK_FD || !mux_stdio_handle(pio->handle, &filetype) ||
	    (filetype == FILE_TYPE_DISK && pio->type != NONSOCK_SYNC_FD)) {
		/* would need WSADuplicateSocket with receiver pid */
		errno = ENOTSUP;
		error("fdpass - unsupported stdio handle");
		return -1;
	}

	msg.magic = W32_FDPASS_MAGIC;
	msg.pid = GetCurrentProcessId();
	msg.handle = (unsigned __int64)(uintptr_t)pio->handle;
	msg.type = pio->type;

	if (fdpass_io(sock, (char*)&msg, sizeof(msg), TRUE) != 0) {
		error("fdpass - failed to send fd %d over fd %d, errno: %d", fd, sock, errno);
		return -1;
	}
	debug3("fdpass - sent fd:%d handle:%p over fd:%d", fd, pio->handle, sock);
	return 0;
}

int
w32_mux_recv_fd(int sock, int control)
{
	struct w32_fdpass_msg msg;
	HANDLE src_proc = NULL, dup = NULL;
	DWORD filetype;
	int fd = -1;

	CHECK_FD(sock);

	if (fdpass_io(sock, (char*)&msg, sizeof(msg), FALSE) != 0) {
		error("fdpass - failed to read fd message from fd %d, errno: %d", sock, errno);
		return -1;
	}

	if (msg.magic != W32_FDPASS_MAGIC ||
	    (msg.type != NONSOCK_FD && msg.type != NONSOCK_SYNC_FD) ||
	    msg.handle == 0 || msg.handle != (uintptr_t)msg.handle ||
	    (intptr_t)msg.handle < 0) {
		error("fdpass - invalid descriptor record from fd %d", sock);
		errno = EINVAL;
		return -1;
	}

	if (fd_table.w32_ios[sock]->type != NONSOCK_FD) {
		errno = ENOTSOCK;
		return -1;
	}
	if (w32_mux_same_peer(control, sock) == -1 ||
	    (sock == control && w32_mux_check_writer(sock) == -1))
		return -1;
	src_proc = fd_table.w32_ios[control]->mux_peer;
	if (GetProcessId(src_proc) != msg.pid) {
		errno = EPERM;
		return -1;
	}

	if (!DuplicateHandle(src_proc, (HANDLE)(uintptr_t)msg.handle,
	    GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
		error("fdpass - DuplicateHandle failed, error: %d", GetLastError());
		errno = EPERM;
		return -1;
	}
	if (!mux_stdio_handle(dup, &filetype) ||
	    (filetype == FILE_TYPE_DISK && msg.type != NONSOCK_SYNC_FD)) {
		CloseHandle(dup);
		errno = ENOTSUP;
		return -1;
	}

	/* Preserve the sender's I/O mode, including for non-console devices. */
	if ((fd = w32_allocate_fd_for_handle(dup, msg.type)) == -1) {
		CloseHandle(dup);
		return -1;
	}
	fd_table.w32_ios[fd]->mux_pipe_stdio = filetype == FILE_TYPE_PIPE;
	debug3("fdpass - received handle:%p from pid:%d as fd:%d type:%d",
	    dup, msg.pid, fd, msg.type);
	return fd;
}

int
w32_fdpass_recv(int sock)
{
	return w32_mux_recv_fd(sock, sock);
}

int
w32_ftruncate(int fd, off_t length)
{
	LARGE_INTEGER new_postion;
	CHECK_FD(fd);

	new_postion.QuadPart = length;
	if (!SetFilePointerEx(w32_fd_to_handle(fd), new_postion, 0, FILE_BEGIN))
		return -1;
	if (!SetEndOfFile(w32_fd_to_handle(fd)))
		return -1;

	return 0;
}

int w32_fchmod(int fd, mode_t mode)
{
	wchar_t *file_path;
	char *file_path_utf8 = NULL;
	int ret = -1;
	CHECK_FD(fd);

	file_path = get_final_path_by_handle(fd_table.w32_ios[fd]->handle);
	if (!file_path)
		goto cleanup;

	if ((file_path_utf8 = utf16_to_utf8(file_path)) == NULL)
		goto cleanup;

	ret = w32_chmod(file_path_utf8, mode);
cleanup:
	if (file_path_utf8)
		free(file_path_utf8);

	return ret;
}

int
w32_fsync(int fd)
{
	CHECK_FD(fd);
	return FlushFileBuffers(w32_fd_to_handle(fd));
}

int fork() 
{ 
	verbose("fork is not supported"); 
	return -1;
}
char * build_commandline_string(const char* cmd, char *const argv[], BOOLEAN prepend_module_path);

/*
 * Build a PROC_THREAD_ATTRIBUTE_LIST that restricts handle inheritance to the
 * supplied set. Caller is expected to pass inheritable handles (entries that
 * are not inheritable will cause CreateProcess to fail with ERROR_INVALID_PARAMETER);
 * duplicate entries are tolerated by the kernel.
 *
 * On success returns a heap-allocated attribute list; caller must release it
 * with DeleteProcThreadAttributeList() followed by free(). Returns NULL on
 * any Win32 failure; caller should fall back to default inherit-all behavior.
 */
static LPPROC_THREAD_ATTRIBUTE_LIST build_inherit_handle_attr_list(HANDLE *handles, SIZE_T count)
{
	LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
	SIZE_T attr_list_size = 0;
	BOOL success;
	DWORD error;

	if (count == 0)
		return NULL;

	success = InitializeProcThreadAttributeList(NULL, 1, 0, &attr_list_size);
	error = GetLastError();
	if (success || error != ERROR_INSUFFICIENT_BUFFER || attr_list_size == 0) {
		debug3("InitializeProcThreadAttributeList size query failed, success:%d error:%lu size:%zu",
			success, error, attr_list_size);
		return NULL;
	}

	attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_list_size);
	if (!attr_list)
		return NULL;
	if (!InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_list_size)) {
		debug3("InitializeProcThreadAttributeList failed, error:%lu", GetLastError());
		free(attr_list);
		return NULL;
	}
	if (!UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, count * sizeof(HANDLE), NULL, NULL)) {
		debug3("UpdateProcThreadAttribute failed, error:%lu", GetLastError());
		DeleteProcThreadAttributeList(attr_list);
		free(attr_list);
		return NULL;
	}
	return attr_list;
}

/* Preserve write order for 2>&1. Duplicates of the same file object may
 * have different access rights, including append-only vs ordinary write. */
static BOOL
same_output_handle(HANDLE a, HANDLE b)
{
	typedef BOOL (WINAPI *compare_fn)(HANDLE, HANDLE);
	compare_fn compare = (compare_fn)(void *)GetProcAddress(
	    GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles");
	ACCESS_MASK access;

	return compare && compare(a, b) && (access = handle_file_access(a)) != 0 &&
	    access == handle_file_access(b);
}

/* Run the same command interpreter as system(), with synchronous pipes for
 * shell output that would otherwise inherit an overlapped file or pipe. */
int
w32_local_command(const char *command)
{
	struct output_relay relays[3] = { 0 };
	HANDLE streams[3] = { NULL }, inherit[3];
	STARTUPINFOEXW si = { 0 };
	PROCESS_INFORMATION pi = { 0 };
	wchar_t *shell = NULL, *args = NULL, *line = NULL;
	wchar_t fallback[MAX_PATH];
	const wchar_t *exe;
	size_t size, count = 0;
	DWORD status, error;
	int pipes[3] = { -1, -1, -1 }, ret = -1;

	if (!w32_stdio_is_overlapped(STDOUT_FILENO) &&
	    !w32_stdio_is_overlapped(STDERR_FILENO))
		return w32_system(command);
	_wdupenv_s(&shell, NULL, L"ComSpec");
	exe = shell;
	if (!exe || !*exe) {
		UINT n = GetSystemDirectoryW(fallback, _countof(fallback));
		if (!n || n >= _countof(fallback) ||
		    wcscat_s(fallback, _countof(fallback), L"\\cmd.exe") != 0)
			goto done;
		exe = fallback;
	}
	if (!(args = utf8_to_utf16(command)))
		goto done;
	size = wcslen(exe) + wcslen(args) + 8;
	if (!(line = calloc(size, sizeof(*line))))
		goto done;
	swprintf_s(line, size, L"\"%ls\" /c %ls", exe, args);
	for (int i = 0; i < 3; i++) {
		HANDLE h = w32_fd_to_handle(i);
		if (!h)
			continue;
		if (i == STDERR_FILENO && pipes[STDOUT_FILENO] != -1 &&
		    same_output_handle(h, relays[STDOUT_FILENO].target)) {
			h = w32_fd_to_handle(pipes[STDOUT_FILENO]);
		} else if (i != STDIN_FILENO && w32_stdio_is_overlapped(i)) {
			if ((pipes[i] = start_output_relay(&relays[i], i)) == -1)
				goto done;
			h = w32_fd_to_handle(pipes[i]);
		}
		if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(),
		    &streams[i], 0, TRUE, DUPLICATE_SAME_ACCESS))
			goto done;
		inherit[count++] = streams[i];
	}
	si.StartupInfo.cb = sizeof(si);
	si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
	si.StartupInfo.hStdInput = streams[0];
	si.StartupInfo.hStdOutput = streams[1];
	si.StartupInfo.hStdError = streams[2];
	if (!(si.lpAttributeList = build_inherit_handle_attr_list(inherit, count)) ||
	    !CreateProcessW(exe, line, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT,
	    NULL, NULL, &si.StartupInfo, &pi))
		goto done;
	if (WaitForSingleObject(pi.hProcess, INFINITE) == WAIT_OBJECT_0 &&
	    GetExitCodeProcess(pi.hProcess, &status))
		ret = (int)status;
 done:
	if (ret == -1)
		error_f("could not run LocalCommand");
	for (int i = 0; i < 3; i++) {
		if (streams[i]) CloseHandle(streams[i]);
		if (pipes[i] != -1) w32_close(pipes[i]);
		if ((error = finish_output_relay(&relays[i], FALSE)) != ERROR_SUCCESS) {
			error_f("writing LocalCommand fd %d: error %lu", i, error);
			ret = -1;
		}
	}
	if (si.lpAttributeList) {
		DeleteProcThreadAttributeList(si.lpAttributeList);
		free(si.lpAttributeList);
	}
	if (pi.hThread) CloseHandle(pi.hThread);
	if (pi.hProcess) CloseHandle(pi.hProcess);
	free(line);
	free(args);
	free(shell);
	return ret;
}

/*
* spawn a child process
* - specified by cmd with arguments argv
* - si_ex provides StartupInfo (including stdio handles) and optional
*   PROC_THREAD_ATTRIBUTE_LIST; caller owns its storage and any
*   buffers it references (e.g. handle-inherit list)
* - flags are passed to CreateProcess call (caller should include
*   EXTENDED_STARTUPINFO_PRESENT when si_ex->lpAttributeList is set)
* spawned child will run as as_user if its not NULL
*/
static int
spawn_child_internal(const char* cmd, char *const argv[], STARTUPINFOEXW *si_ex, unsigned long flags, HANDLE as_user, BOOLEAN prepend_module_path, BOOLEAN load_user_env)
{
	PROCESS_INFORMATION pi;
	BOOL b = FALSE;
	char *cmdline;
	wchar_t * cmdline_utf16 = NULL;
	int ret = -1;

	if ((cmdline = build_commandline_string(cmd, argv, prepend_module_path)) == NULL) {
		errno = ENOMEM;
		goto cleanup;
	}
	if ((cmdline_utf16 = utf8_to_utf16(cmdline)) == NULL) {
		errno = ENOMEM;
		goto cleanup;
	}
	if (strstr(cmd, "sshd-session.exe") || strstr(cmd, "sshd-auth.exe")) {
		flags |= DETACHED_PROCESS;
	}

	char* fidoDebug = NULL;
	size_t len = 0;
	_dupenv_s(&fidoDebug, &len, "FIDO_DEBUG");

	if (is_bash_test_env() ||
		(strstr(cmd, "ssh-pkcs11-helper.exe")) ||
		((fidoDebug == NULL) && strstr(cmd, "ssh-sk-helper.exe"))) {
		debug3("Creating process with CREATE_NO_WINDOW");
		flags |= CREATE_NO_WINDOW;
	}
	
	wchar_t * t = cmdline_utf16;
	do {
		if (as_user) {
			debug3("spawning %ls as user", t);
			LPVOID lpEnvironment = NULL;
			if (load_user_env) {
				CreateEnvironmentBlock(&lpEnvironment, as_user, TRUE);
			}
			if (lpEnvironment) { /* Pass the user environment block to the new process. */
				b = CreateProcessAsUserW(as_user, NULL, t, NULL, NULL, TRUE, flags | CREATE_UNICODE_ENVIRONMENT, lpEnvironment, NULL, &si_ex->StartupInfo, &pi);
				DestroyEnvironmentBlock(lpEnvironment);
			}
			else { /* Pass the current context's environment block to the new process. */
				b = CreateProcessAsUserW(as_user, NULL, t, NULL, NULL, TRUE, flags, NULL, NULL, &si_ex->StartupInfo, &pi);
			}
		}
		else {
			debug3("spawning %ls as subprocess", t);
			b = CreateProcessW(NULL, t, NULL, NULL, TRUE, flags, NULL, NULL, &si_ex->StartupInfo, &pi);
		}
		if(b || GetLastError() != ERROR_FILE_NOT_FOUND || (argv != NULL && *argv != NULL) || cmd[0] == '\"')
			break;
		t++;
		*(cmdline_utf16 + wcslen(cmdline_utf16) - 1) = L'\0';
	} while (t == (cmdline_utf16 + 1));

	if (b) {
		if (register_child(pi.hProcess, pi.dwProcessId) == -1) {
			TerminateProcess(pi.hProcess, 0);
			CloseHandle(pi.hProcess);
			goto cleanup;
		}
		CloseHandle(pi.hThread);
		ret = pi.dwProcessId;
	}
	else {
		errno = GetLastError();
		error("%s failed error:%d", (as_user ? "CreateProcessAsUserW" : "CreateProcessW"), GetLastError());
	}

cleanup:
	if (cmdline)
		free(cmdline);
	if (cmdline_utf16)
		free(cmdline_utf16);
	return ret;
}

/* structures defining binary layout of fd info to be transmitted between parent and child processes*/
struct std_fd_state {
	int num_inherited;
	char in_type;
	char out_type;
	char err_type;
	char padding;
};

struct inh_fd_state {
	int handle;
	short index;
	char type;
	char padding;
};


/* encodes the fd info into a base64 encoded binary blob */
static char*
fd_encode_state(const posix_spawn_file_actions_t *file_actions, HANDLE aux_h[])
{
	char *buf, *encoded;
	struct std_fd_state *std_fd_state;
	struct inh_fd_state *c;
	DWORD len_req = 0;
	BOOL b;
	int i;
	int fd_in = file_actions->stdio_redirect[STDIN_FILENO];
	int fd_out = file_actions->stdio_redirect[STDOUT_FILENO];
	int fd_err = file_actions->stdio_redirect[STDERR_FILENO];
	int num_aux_fds = file_actions->num_aux_fds;
	const int *parent_aux_fds = file_actions->aux_fds_info.parent_fd;
	const int *child_aux_fds = file_actions->aux_fds_info.child_fd;

	buf = malloc(8 * (1 + num_aux_fds));
	if (!buf) {
		errno = ENOMEM;
		return NULL;
	}

	std_fd_state = (struct std_fd_state *)buf;
	std_fd_state->num_inherited = num_aux_fds;
	std_fd_state->in_type = fd_table.w32_ios[fd_in]->type;
	std_fd_state->out_type = fd_table.w32_ios[fd_out]->type;
	std_fd_state->err_type = fd_table.w32_ios[fd_err]->type;

	c = (struct inh_fd_state*)(buf + 8);
	for (i = 0; i < num_aux_fds; i++) {
		c->handle = (int)(intptr_t)aux_h[i];
		c->index = child_aux_fds[i];
		c->type = fd_table.w32_ios[parent_aux_fds[i]]->type;
		c++;
	}

	b = CryptBinaryToStringA(buf, 8 * (1 + num_aux_fds), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &len_req);
	encoded = malloc(len_req);
	if (!encoded) {
		free(buf);
		errno = ENOMEM;
		return NULL;
	}
	b = CryptBinaryToStringA(buf, 8 * (1 + num_aux_fds), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, encoded, &len_req);

	free(buf);
	return encoded;
}

/* decodes fd info from an encoded binary blob */
static void
fd_decode_state(char* enc_buf)
{
	char* buf;
	DWORD req = 0, skipped, out_flags;
	struct std_fd_state *std_fd_state;
	struct inh_fd_state *c;
	int num_inherited = 0;

	CryptStringToBinary(enc_buf, 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, NULL, &req, &skipped, &out_flags);
	buf = malloc(req);
	if (!buf) 
		fatal("out of memory");

	CryptStringToBinary(enc_buf, 0, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, buf, &req, &skipped, &out_flags);

	std_fd_state = (struct std_fd_state *)buf;
	fd_table.w32_ios[0]->type = std_fd_state->in_type;
	if (fd_table.w32_ios[0]->type == SOCK_FD)
		fd_table.w32_ios[0]->internal.state = SOCK_READY;
	fd_table.w32_ios[1]->type = std_fd_state->out_type;
	if (fd_table.w32_ios[1]->type == SOCK_FD)
		fd_table.w32_ios[1]->internal.state = SOCK_READY;
	fd_table.w32_ios[2]->type = std_fd_state->err_type;
	if (fd_table.w32_ios[2]->type == SOCK_FD)
		fd_table.w32_ios[2]->internal.state = SOCK_READY;
	num_inherited = std_fd_state->num_inherited;

	c = (struct inh_fd_state*)(buf + 8);
	while (num_inherited--) {
		struct w32_io* pio = malloc(sizeof(struct w32_io));
		if (!pio)
			fatal("out of memory");
		ZeroMemory(pio, sizeof(struct w32_io));
		pio->handle = (void*)(INT_PTR)c->handle;
		pio->type = c->type;
		if (pio->type == SOCK_FD)
			pio->internal.state = SOCK_READY;
		fd_table_set(pio, c->index);
		c++;
	}

	free(buf);
	return;
}

/*
 * Duplicate stdio + aux fds for the child, build a STARTUPINFOEXW carrying a
 * PROC_THREAD_ATTRIBUTE_HANDLE_LIST allow-list of just those handles, then
 * hand off to spawn_child_internal(). Owns the lifetime of attr_list and the
 * duplicated handles: both are released on the cleanup path after CreateProcess
 * has either consumed or failed to consume them.
 */
int
posix_spawn_internal(pid_t *pidp, const char *path, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[], HANDLE user_token, BOOLEAN prepend_module_path, BOOLEAN load_user_env)
{
	int i, ret = -1;
	int sc_flags = 0;
	char* fd_info = NULL;
	HANDLE aux_handles[MAX_INHERITED_FDS];
	HANDLE stdio_handles[STDERR_FILENO + 1];
	STARTUPINFOEXW si_ex;
	LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
	HANDLE inherit_list[(STDERR_FILENO + 1) + MAX_INHERITED_FDS];
	size_t inherit_count = STDERR_FILENO + 1;
	if (file_actions == NULL || envp) {
		errno = ENOTSUP;
		return -1;
	}

	if (attrp && attrp->flags == POSIX_SPAWN_SETPGROUP)
		sc_flags = CREATE_NEW_PROCESS_GROUP;

	/* prepare handles */
	memset(stdio_handles, 0, sizeof(stdio_handles));
	memset(aux_handles, 0, sizeof(aux_handles));
	stdio_handles[STDIN_FILENO] = dup_handle(file_actions->stdio_redirect[STDIN_FILENO]);
	stdio_handles[STDOUT_FILENO] = dup_handle(file_actions->stdio_redirect[STDOUT_FILENO]);
	stdio_handles[STDERR_FILENO] = dup_handle(file_actions->stdio_redirect[STDERR_FILENO]);
	if (!stdio_handles[STDIN_FILENO] || !stdio_handles[STDOUT_FILENO] || !stdio_handles[STDERR_FILENO]) 
		goto cleanup;
	
	for (i = 0; i < file_actions->num_aux_fds; i++) {
		aux_handles[i] = dup_handle(file_actions->aux_fds_info.parent_fd[i]);
		if (aux_handles[i] == NULL) 
			goto cleanup;
	}

	/* set fd info */
	if ((fd_info = fd_encode_state(file_actions, aux_handles)) == NULL)
		goto cleanup;

	if (_putenv_s(POSIX_FD_STATE, fd_info) != 0)
		goto cleanup;

	/* assemble extended startup info: stdio handles + handle-inheritance allow-list */
	memset(&si_ex, 0, sizeof(si_ex));
	/*
	 * Always size cb as STARTUPINFOEXW. CreateProcess ignores the bytes past
	 * STARTUPINFOW when EXTENDED_STARTUPINFO_PRESENT isn't set, so this is
	 * safe on the attr_list-build-failed fallback path below.
	 */
	si_ex.StartupInfo.cb = sizeof(STARTUPINFOEXW);
	si_ex.StartupInfo.hStdInput = stdio_handles[STDIN_FILENO];
	si_ex.StartupInfo.hStdOutput = stdio_handles[STDOUT_FILENO];
	si_ex.StartupInfo.hStdError = stdio_handles[STDERR_FILENO];
	si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;

	/*
	 * Build an allow-list of handles for PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
	 * With bInheritHandles=TRUE the kernel would otherwise duplicate every handle in
	 * this process marked HANDLE_FLAG_INHERIT into the child.
	 */
	inherit_list[STDIN_FILENO] = stdio_handles[STDIN_FILENO];
	inherit_list[STDOUT_FILENO] = stdio_handles[STDOUT_FILENO];
	inherit_list[STDERR_FILENO] = stdio_handles[STDERR_FILENO];
	for (i = 0; i < file_actions->num_aux_fds; i++)
		inherit_list[inherit_count++] = aux_handles[i];

	attr_list = build_inherit_handle_attr_list(inherit_list, inherit_count);
	if (attr_list) {
		si_ex.lpAttributeList = attr_list;
		sc_flags |= EXTENDED_STARTUPINFO_PRESENT;
	} else {
		/* Fall back to the default inherit-all behavior rather than fail the spawn. */
		debug3("PROC_THREAD_ATTRIBUTE_HANDLE_LIST setup failed; using default handle inheritance");
	}

	i = spawn_child_internal(path, argv + 1, &si_ex, sc_flags, user_token, prepend_module_path, load_user_env);
	if (i == -1)
		goto cleanup;
	if (pidp)
		*pidp = i;
	ret = 0;
cleanup:
	if (attr_list) {
		DeleteProcThreadAttributeList(attr_list);
		free(attr_list);
	}
	_putenv_s(POSIX_FD_STATE, "");
	for (i = 0; i <= STDERR_FILENO; i++) {
		if (stdio_handles[i] != NULL) {
			if (fd_table.w32_ios[file_actions->stdio_redirect[i]]->type == SOCK_FD)
				closesocket((SOCKET)stdio_handles[i]);
			else
				CloseHandle(stdio_handles[i]);
		}
	}
	for (i = 0; i < file_actions->num_aux_fds; i++) {
		if (aux_handles[i] != NULL) {
			if (fd_table.w32_ios[file_actions->aux_fds_info.parent_fd[i]]->type == SOCK_FD)
				closesocket((SOCKET)aux_handles[i]);
			else
				CloseHandle(aux_handles[i]);
		}
	}
	if (fd_info)
		free(fd_info);
	
	return ret;
}

int
posix_spawn(pid_t *pidp, const char *path, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
{
	return posix_spawn_internal(pidp, path, file_actions, attrp, argv, envp, NULL, TRUE, TRUE);
}

int
posix_spawnp(pid_t *pidp, const char *file, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
{
	return posix_spawn_internal(pidp, file, file_actions, attrp, argv, envp, NULL, FALSE, TRUE);
}

int
posix_spawn_as_user(pid_t *pidp, const char *file, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[], HANDLE user_token)
{
	return posix_spawn_internal(pidp, file, file_actions, attrp, argv, envp, user_token, TRUE, TRUE);
}

int
posix_spawnp_as_user(pid_t *pidp, const char *file, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[], HANDLE user_token)
{
	return posix_spawn_internal(pidp, file, file_actions, attrp, argv, envp, user_token, FALSE, TRUE);
}
