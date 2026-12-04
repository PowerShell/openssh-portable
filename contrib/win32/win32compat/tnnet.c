/*
 * Author: Microsoft Corp.
 *
 * Copyright (c) 2017 Microsoft Corp.
 * All rights reserved
 *
 * This file is responsible for terminal emulation related network calls to 
 * invoke ANSI parsing engine.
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

#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <windows.h>
#include "inc\utf.h"
#include "inc\string.h"
#include "console.h"
#include "misc_internal.h"

#define dwBuffer 4096

extern BOOL isConsoleVTSeqAvailable;
extern int track_view_port_no_pty_hack;
extern bool gbVTAppMode;
BOOL isFirstPacket = TRUE;

/*
 * Server will always be returning a sequence of ANSI control characters which the client
 * protocol can either passthru directly to the console or transform based on an output terminal
 * type. We're not using termcap so we're only supporting the ANSI (vt100) sequences that
 * are hardcoded in the server and will be transformed to Windows Console commands.
 */
DWORD
processBuffer(HANDLE handle, char *buf, DWORD len, DWORD *written)
{
	const char *applicationModeSeq = "\x1b[?1h";
	const DWORD applicationModeSeqLen = (DWORD)strlen(applicationModeSeq);
	const char *normalModeSeq = "\x1b[?1l";
	const DWORD normalModeSeqLen = (DWORD)strlen(normalModeSeq);
	const char *clsSeq = "\x1b[2J";
	const char *appModePtr = NULL;
	const char *normalModePtr = NULL;

	DWORD error = ERROR_SUCCESS;

	*written = 0;
	if (len == 0)
		return ERROR_SUCCESS;

	if(isFirstPacket) {
		isFirstPacket = FALSE;

		/* Windows server at first sends the "cls" after the connection is established.
		 * There is a bug in the conhost which causes the visible window data to loose so to
		 * mitigate that issue we need to first move the visible window so that the cursor is at the top of the visible window.
		 */
		if (strstr(buf, clsSeq))
			ConMoveCursorTopOfVisibleWindow();
	}

	if (!isConsoleVTSeqAvailable) {
		if (len >= applicationModeSeqLen && (appModePtr = strrstr(buf, applicationModeSeq)))
			gbVTAppMode = true;

		if (len >= normalModeSeqLen && (normalModePtr = strrstr(buf, normalModeSeq)))
		{
			if (appModePtr && (appModePtr > normalModePtr))
				gbVTAppMode = true;
			else
				gbVTAppMode = false;
		}
	}

	/* WriteFile() gets messy when user does scroll up/down so we need to restore the visible window.
	 * It's a conhost bug but we need to live with it as they are not going to back port the fix.
	 */
	if(track_view_port_no_pty_hack)
		ConRestoreViewRect_NoPtyHack();

	/* Console has the capability to parse so pass the raw buffer to console directly */
	if (!WriteFile(handle, buf, len, written, NULL))
		error = GetLastError();

	if (track_view_port_no_pty_hack)
		ConSaveViewRect_NoPtyHack();

	return error;
}
