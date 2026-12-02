/*
 * Author: Manoj Ampalam <manojamp@microsoft.com>
 *  read() and write() on tty using worker threads to handle 
 *  synchronous Windows Console IO
 * 
 * Author: Ray Hayes <ray.hayes@microsoft.com>
 *  TTY/PTY support added by capturing all terminal input events
 *
 * Author: Balu <bagajjal@microsoft.com>
 *  Misc fixes and code cleanup
 *
 * Author: Manoj Ampalam <manojamp@microsoft.com>
 *  Extended support to other Windows IO that does not support 
 *  overlapped IO. Ex. pipe handles returned by CreatePipe()
 * 
 * Copyright (c) 2017 Microsoft Corp.
 * All rights reserved
 *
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

#include <Windows.h>
#include <process.h>
#include "w32fd.h"
#include "tncon.h"
#include "inc\utf.h"
#include "debug.h"
#include "tnnet.h"
#include "misc_internal.h"

extern int in_raw_mode;
BOOL isFirstTime = TRUE;

/* APC that gets queued on main thread when a sync Read completes on worker thread */
static VOID CALLBACK
ReadAPCProc(_In_ ULONG_PTR dwParam)
{
	struct w32_io* pio = (struct w32_io*)dwParam;
	debug5("TermRead CB - io:%p, bytes: %d, pending: %d, error: %d", pio, pio->read_details.completed,
		pio->read_details.pending, pio->sync_read_status.error);
	pio->read_details.error = pio->sync_read_status.error;
	pio->read_details.remaining = pio->sync_read_status.transferred;
	pio->read_details.completed = 0;
	pio->read_details.pending = FALSE;
	WaitForSingleObject(pio->read_overlapped.hEvent, INFINITE);
	CloseHandle(pio->read_overlapped.hEvent);
	pio->read_overlapped.hEvent = 0;
}

/* Read worker thread */
static unsigned __stdcall
ReadThread(_In_ LPVOID lpParameter)
{
	int nBytesReturned = 0;
	struct w32_io* pio = (struct w32_io*)lpParameter;

	debug5("TermRead thread, io:%p", pio);
	memset(&pio->sync_read_status, 0, sizeof(pio->sync_read_status));
	if (w32_handle_is_console(WINHANDLE(pio))) {
		if (in_raw_mode) {
			while (nBytesReturned == 0 && !InterlockedCompareExchange(&pio->closing, 0, 0)) {
				nBytesReturned = ReadConsoleForTermEmul(WINHANDLE(pio),
					pio->read_details.buf, pio->read_details.buf_size);
			}
			pio->sync_read_status.transferred = nBytesReturned;
		}  else {
			if (isFirstTime) {
				isFirstTime = false;

				DWORD dwAttributes;
				if (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &dwAttributes)) {
					dwAttributes |= (ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
					if (!SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), dwAttributes))
						debug2("SetConsoleMode on STD_INPUT_HANDLE failed with %d", GetLastError());
				} else if (GetLastError() != ERROR_INVALID_HANDLE)
					debug2("GetConsoleMode on STD_INPUT_HANDLE failed with %d", GetLastError());

			}

			if (!ReadFile(WINHANDLE(pio), pio->read_details.buf,
				pio->read_details.buf_size, &(pio->sync_read_status.transferred), NULL)) {
				debug4("ReadThread - ReadFile failed, error:%d, io:%p", GetLastError(), pio); 
				pio->sync_read_status.error = GetLastError();
				goto done;
			}

			if (pio->sync_read_status.transferred) {
				char *p = NULL;
				if (p = strstr(pio->read_details.buf, "\r\n"))
					*p++ = '\n';
				else if (p = strstr(pio->read_details.buf, "\r"))
					*p++ = '\n';

				if (p) {
					*p = '\0';
					pio->sync_read_status.transferred = (DWORD)strlen(pio->read_details.buf);
				}
			}
		}
	} else {
		if (!ReadFile(WINHANDLE(pio), pio->read_details.buf,
		    pio->read_details.buf_size, &(pio->sync_read_status.transferred), NULL)) {
			debug4("ReadThread - ReadFile failed, error:%d, io:%p", GetLastError(), pio); 
			pio->sync_read_status.error = GetLastError();
			goto done;
		}

		/* If there is no data to be read then set the error to ERROR_HANDLE_EOF */
		if (!pio->sync_read_status.transferred) {
			pio->sync_read_status.error = ERROR_HANDLE_EOF;
		}
	}

done:
	if (0 == QueueUserAPC(ReadAPCProc, main_thread, (ULONG_PTR)pio)) {		
		pio->read_details.pending = FALSE;
		pio->read_details.error = GetLastError();
		debug_assert_internal();
	}

	return 0;
}

/* Initiates read on tty */
int
syncio_initiate_read(struct w32_io* pio)
{
	HANDLE read_thread;

	debug5("syncio_initiate_read io:%p", pio);
	if (pio->read_details.buf_size == 0) {
		pio->read_details.buf = malloc(TERM_IO_BUF_SIZE);
		if (pio->read_details.buf == NULL) {
			errno = ENOMEM;
			return -1;
		}
		pio->read_details.buf_size = TERM_IO_BUF_SIZE;
	}

	read_thread = (HANDLE) _beginthreadex(NULL, 0, ReadThread, pio, 0, NULL);
	if (read_thread == NULL) {
		errno = errno_from_Win32LastError();
		debug3("TermRead initiate - ERROR _beginthreadex %d, io:%p", GetLastError(), pio);
		return -1;
	}

	pio->read_overlapped.hEvent = read_thread;
	pio->read_details.pending = TRUE;
	return 0;
}

/* APC that gets queued on main thread when a sync Write completes on worker thread */
static VOID CALLBACK 
WriteAPCProc(_In_ ULONG_PTR dwParam)
{
	struct w32_io* pio = (struct w32_io*)dwParam;
	debug5("TermWrite CB - io:%p, bytes: %d, pending: %d, error: %d", pio, pio->write_details.completed,
		pio->write_details.pending, pio->sync_write_status.error);
	pio->write_details.error = pio->sync_write_status.error;
	pio->write_details.remaining -= pio->sync_write_status.transferred;
	/* TODO- assert that reamining is 0 by now */
	pio->write_details.completed = 0;
	pio->write_details.pending = FALSE;
	WaitForSingleObject(pio->write_overlapped.hEvent, INFINITE);
	CloseHandle(pio->write_overlapped.hEvent);
	pio->write_overlapped.hEvent = 0;
}


/* Leave a trailing UTF-8 prefix for the next write on this descriptor.
 * Invalid input elsewhere is handled by MultiByteToWideChar. */
static DWORD
utf8_tail_length(const BYTE *buf, DWORD bytes)
{
	DWORD i = bytes, width;
	BYTE lead;

	while (i && bytes - i < 3 && (buf[i - 1] & 0xc0) == 0x80)
		i--;
	if (!i)
		return 0;
	lead = buf[--i];
	if (lead < 0xc2 || lead > 0xf4)
		return 0;
	if (bytes - i > 1 && ((lead == 0xe0 && buf[i + 1] < 0xa0) ||
	    (lead == 0xed && buf[i + 1] >= 0xa0) ||
	    (lead == 0xf0 && buf[i + 1] < 0x90) ||
	    (lead == 0xf4 && buf[i + 1] >= 0x90)))
		return 0; /* already invalid, regardless of the next byte */
	width = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
	return bytes - i < width ? bytes - i : 0;
}

DWORD
console_flush_utf8(struct w32_io *pio)
{
	DWORD written;

	if (!pio->utf8_tail_len)
		return ERROR_SUCCESS;
	if (!WriteConsoleW(pio->handle, L"\xfffd", 1, &written, NULL) || written != 1)
		return ERROR_WRITE_FAULT;
	pio->utf8_tail_len = 0;
	return ERROR_SUCCESS;
}

/* Return the complete prefix in buf and save the rest for the next call.
 * The caller reserves three extra bytes for the previous prefix. */
DWORD
console_utf8_chunk(char *buf, DWORD bytes, char tail[3], DWORD *tail_len)
{
	if (*tail_len) {
		memmove(buf + *tail_len, buf, bytes);
		memcpy(buf, tail, *tail_len);
		bytes += *tail_len;
	}
	*tail_len = utf8_tail_length((const BYTE *)buf, bytes);
	bytes -= *tail_len;
	memcpy(tail, buf + bytes, *tail_len);
	return bytes;
}

static DWORD
write_console_utf8(struct w32_io *pio, char *buf, DWORD bytes)
{
	wchar_t *text;
	DWORD n, off = 0, error = ERROR_SUCCESS;
	int chars;

	bytes = console_utf8_chunk(buf, bytes, pio->utf8_tail, &pio->utf8_tail_len);
	if (bytes == 0)
		return ERROR_SUCCESS;
	if ((text = malloc(bytes * sizeof(*text))) == NULL)
		return ERROR_NOT_ENOUGH_MEMORY;
	if ((chars = MultiByteToWideChar(CP_UTF8, 0, buf, bytes, text, bytes)) == 0)
		error = GetLastError();
	while (off < (DWORD)chars) {
		if (!WriteConsoleW(pio->handle, text + off, chars - off, &n, NULL) || !n) {
			error = ERROR_WRITE_FAULT;
			break;
		}
		off += n;
	}
	free(text);
	return error;
}

/* Write worker thread */
static unsigned __stdcall
WriteThread(_In_ LPVOID lpParameter)
{
	struct w32_io* pio = (struct w32_io*)lpParameter;
	debug5("WriteThread thread, io:%p", pio);

	if (w32_handle_is_console(WINHANDLE(pio))) {
		pio->write_details.buf[pio->sync_write_status.to_transfer] = '\0';
		if (0 == in_raw_mode) {
			pio->sync_write_status.error = write_console_utf8(pio,
			    pio->write_details.buf, pio->sync_write_status.to_transfer);
			if (!pio->sync_write_status.error)
				pio->sync_write_status.transferred = pio->sync_write_status.to_transfer;
		} else if ((pio->sync_write_status.error = console_flush_utf8(pio)) == 0) {
			pio->sync_write_status.error = processBuffer(WINHANDLE(pio),
			    pio->write_details.buf, pio->sync_write_status.to_transfer,
			    &pio->sync_write_status.transferred);
		}
	} else {
		if (!WriteFile(WINHANDLE(pio), pio->write_details.buf, pio->sync_write_status.to_transfer,
		    &(pio->sync_write_status.transferred), NULL)) {
			pio->sync_write_status.error = GetLastError();
			debug4("WriteThread - WriteFile %d, io:%p", GetLastError(), pio);
		}
	}

	
	if (0 == QueueUserAPC(WriteAPCProc, main_thread, (ULONG_PTR)pio)) {
		error("WriteThread thread - ERROR QueueUserAPC failed %d, io:%p", GetLastError(), pio);
		pio->write_details.pending = FALSE;
		pio->write_details.error = GetLastError();
		debug_assert_internal();
	}

	return 0;
}

/* Initiates write on tty */
int
syncio_initiate_write(struct w32_io* pio, DWORD num_bytes)
{
	HANDLE write_thread;
	debug5("syncio_initiate_write initiate io:%p", pio);
	memset(&(pio->sync_write_status), 0, sizeof(pio->sync_write_status));
	pio->sync_write_status.to_transfer = num_bytes;
	write_thread = (HANDLE)_beginthreadex(NULL, 0, WriteThread, pio, 0, NULL);
	if (write_thread == NULL) {
		errno = errno_from_Win32LastError();
		debug3("syncio_initiate_write initiate - ERROR _beginthreadex %d, io:%p", GetLastError(), pio);
		return -1;
	}

	pio->write_overlapped.hEvent = write_thread;
	pio->write_details.pending = TRUE;
	return 0;
}

static VOID CALLBACK
WakeConsoleReader(_In_ ULONG_PTR dwParam)
{
	(void)dwParam; /* wake DataAvailable() */
}

/* close */
int 
syncio_close(struct w32_io* pio)
{
	debug4("syncio_close - pio:%p", pio);

	/*
	* Wait for io write operation that is called by worker thread to terminate
	* to avoid the write operation being terminated prematurely by CancelIoEx.
	* If you see any process waiting here indefinitely - its because no one
	* is draining from other end of the pipe. This is an unfortunate
	* consequence that should otherwise have very little impact on practical
	* scenarios.
	*/
	if (pio->write_overlapped.hEvent != NULL) {
		WaitForSingleObject(pio->write_overlapped.hEvent, INFINITE);

		/* The completion APC normally closes the worker handle. */
		SleepEx(0, TRUE);
		if (pio->write_overlapped.hEvent != NULL)
			CloseHandle(pio->write_overlapped.hEvent);
	}

	DWORD flush_error = console_flush_utf8(pio);
	/* A worker may not yet have entered ReadFile when close starts. Retry
	 * cancellation until it exits, then dispatch its completion APC. */
	if (pio->read_overlapped.hEvent != NULL) {
		HANDLE worker = pio->read_overlapped.hEvent;
		InterlockedExchange(&pio->closing, 1);
		do {
			if (FILETYPE(pio) == FILE_TYPE_CHAR)
				QueueUserAPC(WakeConsoleReader, worker, 0);
			CancelSynchronousIo(worker);
		} while (WaitForSingleObject(worker, 50) == WAIT_TIMEOUT);
		SleepEx(0, TRUE);
		if (pio->read_overlapped.hEvent != NULL)
			CloseHandle(pio->read_overlapped.hEvent);
	}

	/* TODO - fix this, closing Console handles is interfering with TTY/PTY rendering */
	if (!w32_handle_is_console(WINHANDLE(pio)))
		CloseHandle(WINHANDLE(pio));
	if (pio->read_details.buf)
		free(pio->read_details.buf);
	if (pio->write_details.buf)
		free(pio->write_details.buf);
	free(pio);
	if (flush_error) {
		errno = errno_from_Win32Error(flush_error);
		return -1;
	}
	return 0;
}
