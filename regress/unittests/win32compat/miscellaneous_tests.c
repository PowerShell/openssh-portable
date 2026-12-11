#include "includes.h"
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <misc_internal.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <spawn.h>
#include <unistd.h>

#include "../test_helper/test_helper.h"
#include "tests.h"

int retValue;

// The ioctl() testcase is failing when ran from Run-OpenSSHUnitTest.
void 
test_ioctl()
{
	if(!isatty(fileno(stdin))) return;

	TEST_START("ioctl");

	struct winsize ws;
	memset(&ws, 0, sizeof(ws));
	retValue = ioctl(fileno(stdin), TIOCGWINSZ, &ws);
	ASSERT_INT_EQ(retValue, 0);
	ASSERT_INT_NE(ws.ws_col, 0);
	ASSERT_INT_NE(ws.ws_row, 0);
	ASSERT_INT_NE(ws.ws_xpixel, 0);
	ASSERT_INT_NE(ws.ws_ypixel, 0);	

	TEST_DONE();
}

void
test_path_conversion_utilities()
{
	TEST_START("path conversion utilities");

	char *s = "c:\\testdir\\test";
	char *windows_style_path = dup_str(s);
	if (windows_style_path == NULL)
		goto out;
	int len = strlen(windows_style_path);
	char *backup = malloc(len + 1);
	if (backup == NULL)
		goto out;
	strncpy(backup, windows_style_path, len);
	backup[len] = '\0';

	convertToForwardslash(windows_style_path);

	char *tmpStr = strstr(windows_style_path, "\\");
	ASSERT_PTR_EQ(tmpStr, NULL);

	convertToBackslash(windows_style_path);
	tmpStr = strstr(windows_style_path, "/");
	ASSERT_PTR_EQ(tmpStr, NULL);

	retValue = strcmp(windows_style_path, backup);
	ASSERT_INT_EQ(retValue, 0);
out:
	if (windows_style_path)
		free(windows_style_path);

	TEST_DONE();
}

void
test_sanitizedpath()
{
	TEST_START("win32 program dir");
	
	char *win32prgdir_utf8 = __progdir;
	ASSERT_PTR_NE(win32prgdir_utf8, NULL);

	ASSERT_PTR_EQ(resolved_path_utf16(NULL), NULL);
	ASSERT_INT_EQ(errno, EINVAL);

	wchar_t *win32prgdir = utf8_to_utf16(win32prgdir_utf8);
	wchar_t *ret = resolved_path_utf16(win32prgdir_utf8);
	/* resolved path will return in unix file format ex - c:/test/1/ */
	convertToBackslashW(ret);
	retValue = wcscmp(win32prgdir, ret);
	ASSERT_INT_EQ(retValue, 0);
	free(ret);

	size_t win32prgdir_len = strlen(win32prgdir_utf8);
	char *tmp_path = malloc(win32prgdir_len + 2); /* 1-NULL and 1-adding "/" */
	if (tmp_path == NULL)
		goto out;
	tmp_path[0] = '/';
	strcpy(tmp_path+1, win32prgdir_utf8);
	tmp_path[win32prgdir_len+1] = '\0';

	ret = resolved_path_utf16(tmp_path);
	/* resolved path will return in unix file format ex - c:/test/1/ */
	convertToBackslashW(ret);
	retValue = wcscmp(win32prgdir, ret);
	ASSERT_INT_EQ(retValue, 0);
	free(ret);

	char s1[4];
	wchar_t s2[4];
	s1[0] = '/', s1[1] = win32prgdir[0],  s1[2] = ':', s1[3] = '\0';
	s2[0] = win32prgdir[0], s2[1] = ':', s2[2] = '\\', s2[3] = '\0';	
	ret = resolved_path_utf16(s1);
	/* resolved path will return in unix file format ex - c:/test/1/ */
	convertToBackslashW(ret);
	retValue = wcscmp(ret, s2);
	ASSERT_INT_EQ(retValue, 0);
	free(ret);
out:
	free(win32prgdir);

	TEST_DONE();
}

void
test_pw()
{
	TEST_START("pw tests");

	struct passwd *pw = NULL;
	pw = getpwuid(0);
	ASSERT_PTR_NE(pw, NULL);

	struct passwd *pw1 = NULL;
	char *user = dup_str(pw->pw_name);
	if (user != NULL) {
		pw1 = getpwnam(user);
		ASSERT_PTR_NE(pw1, NULL);
	}
	TEST_DONE();
}

void
test_statvfs()
{
	TEST_START("test statvfs");

	struct statvfs st;
	char cwd[PATH_MAX];

	char *tmp = getcwd(cwd, PATH_MAX);
	ASSERT_PTR_NE(tmp, NULL);

	retValue = statvfs(NULL, &st);
	ASSERT_INT_EQ(retValue, -1);

	explicit_bzero(&st, sizeof(st));
	retValue = statvfs(cwd, &st);
	ASSERT_INT_EQ(retValue, 0);
	ASSERT_INT_NE(st.f_bavail, 0);

	TEST_DONE();
}

void test_realpath()
{
	TEST_START("test realpath");

	char resolved_path[PATH_MAX];
	char *ret = NULL;
	char *expectedOutput1 = "/c:/windows/system32";
	char *expectedOutput2 = "/c:/";

	ret = realpath(NULL, NULL);
	ASSERT_PTR_EQ(ret, NULL);

	ret = realpath("c:\\windows\\system32", NULL);
	ASSERT_PTR_EQ(ret, NULL);

	ret = realpath(NULL, resolved_path);
	ASSERT_PTR_EQ(ret, NULL);

	ret = realpath("c:\\windows\\system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("/c:\\windows\\system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("/c:\\windows\\.\\system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("/c:\\windows\\.\\..\\windows\\system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("/c:\\windows/.\\..\\windows\\system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("c:/windows/system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("/c:/windows/system32", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput1);

	ret = realpath("c:", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput2);

	ret = realpath("c:\\", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput2);

	ret = realpath("/c:", resolved_path);
	ASSERT_STRING_EQ(ret, expectedOutput2);

	ASSERT_PTR_NE(ret = realpath("/c:/..", resolved_path), NULL);
	ASSERT_STRING_EQ(ret, "/");

	ASSERT_PTR_NE(ret = realpath("/", resolved_path), NULL);
	ASSERT_STRING_EQ(ret, "/");

	ASSERT_PTR_NE(ret = realpath("\\", resolved_path), NULL);
	ASSERT_STRING_EQ(ret, "/");


	TEST_DONE();
}

void
test_chroot()
{
	int fd;
	FILE *f;
	char path[PATH_MAX], test_root[PATH_MAX];

	/* test directory setup */
	_wsystem(L"RD /S /Q chroot-testdir >NUL 2>&1");
	CreateDirectoryW(L"chroot-testdir", NULL);
	CreateDirectoryW(L"chroot-testdir\\world", NULL);
	_wsystem(L"echo in-world > chroot-testdir\\world\\w.Txt");
	CreateDirectoryW(L"chroot-testdir\\jail", NULL);
	CreateDirectoryW(L"chroot-testdir\\jail\\d1", NULL);
	_wsystem(L"echo in-jail > chroot-testdir\\jail\\d1\\j.Txt");
	/* create links to world within jail */
	_wsystem(L"mklink /D chroot-testdir\\jail\\world-sl ..\\world");
	_wsystem(L"mklink /J chroot-testdir\\jail\\world-jn chroot-testdir\\world");
		
	TEST_START("chroot on invalid path");
	ASSERT_INT_EQ(chroot("blah"), -1);
	ASSERT_INT_EQ(chroot("\\c:\\blah"), -1);
	ASSERT_INT_EQ(chroot("/c:/blah"), -1);
	TEST_DONE();

	TEST_START("access world before chroot");
	ASSERT_INT_NE(fd = open("chroot-testdir\\jail\\world-jn\\w.Txt", 0), -1);
	close(fd);
	ASSERT_PTR_NE(f = fopen("chroot-testdir\\jail\\world-jn\\w.Txt", "r"), NULL);
	fclose(f);
	TEST_DONE();

	TEST_START("real chroot now");
	getcwd(path, PATH_MAX);
	getcwd(test_root, PATH_MAX);
	strcat(path, "\\chroot-testdir\\jail");
	ASSERT_INT_EQ(chdir(path), 0);
	ASSERT_INT_EQ(chroot(path), 0);
	TEST_DONE();

	TEST_START("chdir; getcwd and realpath");
	ASSERT_PTR_NE(getcwd(path, PATH_MAX), NULL);
	ASSERT_STRING_EQ(path, "\\");
	ASSERT_INT_NE(chdir(test_root), 0);
	ASSERT_INT_EQ(chdir("d1"), 0);
	ASSERT_PTR_NE(realpath("..", path), NULL);
	ASSERT_STRING_EQ(path, "/");
	ASSERT_PTR_NE(getcwd(path, PATH_MAX), NULL);
	ASSERT_STRING_EQ(path, "\\d1");
	ASSERT_PTR_NE(realpath(".", path), NULL);
	ASSERT_STRING_EQ(path, "/d1");
	ASSERT_PTR_EQ(realpath("..\\..\\", path), NULL);
	ASSERT_INT_EQ(errno, EACCES);
	TEST_DONE();

	TEST_START("file io within jail");
	ASSERT_INT_NE(fd = open("\\d1\\j.txt", 0), -1);
	close(fd);
	ASSERT_INT_NE(fd = open("\\d1/j.txt", 0), -1);
	close(fd);
	ASSERT_INT_NE(fd = open("/d1/j.txt", 0), -1);
	close(fd);
	ASSERT_INT_NE(fd = open("/dev/null", 0), -1);
	close(fd);
	ASSERT_PTR_NE(f = fopen("\\d1\\j.txt", "r"), NULL);
	fclose(f);
	ASSERT_PTR_NE(f = fopen("/dev/null", "w"), NULL);
	fclose(f);
	ASSERT_INT_EQ(chdir("/"), 0);
	ASSERT_INT_NE(fd = open("d1/j.txt", 0), -1);
	close(fd);
	ASSERT_PTR_NE(f = fopen("d1\\j.txt", "r"), NULL);
	fclose(f);
	ASSERT_INT_EQ(chdir("\\d1"), 0);
	ASSERT_INT_NE(fd = open("j.txt", 0), -1);
	close(fd);
	ASSERT_PTR_NE(f = fopen("j.txt", "r"), NULL);
	fclose(f);
	TEST_DONE();

	TEST_START("access world after chroot");
	ASSERT_INT_EQ(chdir("/"), 0);
	ASSERT_INT_EQ(fd = open(test_root, 0), -1);
	ASSERT_INT_EQ(errno, ENOENT);
	ASSERT_INT_EQ(fd = open("..\\", 0), -1);
	ASSERT_INT_EQ(errno, EACCES);
	ASSERT_INT_EQ(fd = open("../", 0), -1);
	ASSERT_INT_EQ(errno, EACCES);
	ASSERT_INT_EQ(fd = open("../outofjail.txt", O_CREAT), -1);
	ASSERT_INT_EQ(errno, EACCES);
	/* ensure outofjail.txt is not created by the above call*/
	path[0] = '\0';
	strcat(path, test_root);
	strcat(path, "\\chroot-testdir\\outofjail.txt");
	ASSERT_INT_EQ(fd = _open(path, 0), -1);
	ASSERT_INT_EQ(errno, ENOENT);
	ASSERT_INT_EQ(fd = open("world-jn\\w.Txt", 0), -1);
	ASSERT_INT_EQ(errno, EACCES);
	ASSERT_PTR_EQ(f = fopen("world-jn\\w.Txt", "r"), NULL);
	ASSERT_INT_EQ(errno, EACCES); 
	ASSERT_INT_EQ(fd = open("world-sl\\w.Txt", 0), -1);
	ASSERT_INT_EQ(errno, EACCES); 
	ASSERT_PTR_EQ(f = fopen("world-sl\\w.Txt", "r"), NULL);
	ASSERT_INT_EQ(errno, EACCES); 
	TEST_DONE();


	//_wsystem(L"RD /S /Q chroot-testdir >NUL 2>&1");
}

void
test_build_exec_command()
{
	char *out;
	int is_file_transfer;

	TEST_START("arg is null");
	out = build_exec_command(NULL, &is_file_transfer);
	ASSERT_PTR_EQ(out, NULL);
	ASSERT_INT_EQ(is_file_transfer, 0);
	TEST_DONE();

	TEST_START("ordinary command");
	out = build_exec_command("echo hello", &is_file_transfer);
	ASSERT_STRING_EQ(out, "echo hello");
	ASSERT_INT_EQ(is_file_transfer, 0);
	free(out);
	TEST_DONE();

	TEST_START("scp tests");
	out = build_exec_command("sCp -arg", &is_file_transfer);
	ASSERT_STRING_EQ(out, "scp.exe -arg");
	ASSERT_INT_EQ(is_file_transfer, 1);
	free(out);
	out = build_exec_command("sCp.exe -arg1 -arg2", &is_file_transfer);
	ASSERT_STRING_EQ(out, "scp.exe -arg1 -arg2");
	ASSERT_INT_EQ(is_file_transfer, 1);
	free(out);
	TEST_DONE();

	TEST_START("sftp tests");
	out = build_exec_command("internal-sftp \"arg1 arg2\"", &is_file_transfer);
	ASSERT_STRING_EQ(out, "sftp-server.exe \"arg1 arg2\"");
	ASSERT_INT_EQ(is_file_transfer, 1);
	free(out);
	out = build_exec_command("SFTP-server.exe -arg", &is_file_transfer);
	ASSERT_STRING_EQ(out, "sftp-server.exe -arg");
	ASSERT_INT_EQ(is_file_transfer, 1);
	free(out);
	out = build_exec_command("sftp-SERVER -arg", &is_file_transfer);
	ASSERT_STRING_EQ(out, "sftp-server.exe -arg");
	ASSERT_INT_EQ(is_file_transfer, 1);
	free(out);
	TEST_DONE();
}

void
test_build_commandline_string()
{
	char *out, in[PATH_MAX], buf[PATH_MAX];

	TEST_START("cmd is null");
	out = build_commandline_string(NULL, NULL, TRUE);
	ASSERT_PTR_EQ(out, NULL);
	TEST_DONE();

	TEST_START("arg is null");
	out = build_commandline_string("\"c:\\windows\\system32\\cmd.exe\" /c arg", NULL, FALSE);
	ASSERT_STRING_EQ(out, "\"c:\\windows\\system32\\cmd.exe\" /c arg");
	free(out);
	out = build_commandline_string("cmd.exe /c ping.exe", NULL, FALSE);
	ASSERT_STRING_EQ(out, "\"cmd.exe\" /c ping.exe");
	sprintf_s(in, PATH_MAX, "\"%s\\%s\"", __progdir, "ssh-shellhost.exe\" -c \"arg1 arg2\"");
	out = build_commandline_string(in, NULL, TRUE);
	ASSERT_STRING_EQ(out, in);
	out = build_commandline_string("\"ssh-shellhost.exe\" -c \"arg1 arg2\"", NULL, TRUE);
	sprintf_s(buf, PATH_MAX, "\"%s\\%s", __progdir, "ssh-shellhost.exe\" -c \"arg1 arg2\"");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	out = build_commandline_string("\"cmd.exe\" /c \"arg1 arg2\"", NULL, FALSE);
	ASSERT_STRING_EQ(out, "\"cmd.exe\" /c \"arg1 arg2\"");
	free(out);
	TEST_DONE();

	char *argv[4] = { NULL, };
	argv[0] = "\"C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"";
	argv[1] = "-c";
	argv[2] = "arg1 arg2";
	TEST_START("arg is not null");
	out = build_commandline_string(argv[0], argv + 1, TRUE);
	sprintf_s(buf, PATH_MAX, "%s %s %s", argv[0], argv[1], "\"arg1 arg2\"");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	argv[0] = "C:\\my folder\\bash.exe";
	argv[2] = "\"arg1\\arg2\"";
	out = build_commandline_string(argv[0], argv + 1, TRUE);
	sprintf_s(buf, PATH_MAX, "\"%s\" %s %s", argv[0], argv[1], "\\\"arg1\\arg2\\\"");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	argv[2] = "\"arg1 arg2\\\"";
	out = build_commandline_string(argv[0], argv + 1, TRUE);
	sprintf_s(buf, PATH_MAX, "\"%s\" %s %s", argv[0], argv[1], "\"\\\"arg1 arg2\\\\\\\"\"");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	argv[0] = "\"c:\\cygwin64\\bin\\ba.exe\"";
	argv[2] = "arg1\\arg2";
	out = build_commandline_string(argv[0], argv + 1, TRUE);
	sprintf_s(buf, PATH_MAX, "%s %s %s", argv[0], argv[1], "arg1\\arg2");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	argv[0] = "\"c:\\cygwin64\\bin\\ba.exe\"";
	argv[2] = "'arg1 \\arg2\\\"'";
	out = build_commandline_string(argv[0], argv + 1, TRUE);
	sprintf_s(buf, PATH_MAX, "%s %s %s", argv[0], argv[1], "'arg1 \\arg2\\\\\\\"'");
	ASSERT_STRING_EQ(out, buf);
	free(out);
	TEST_DONE();
}

static int
parent_console_has_process(DWORD pid)
{
	DWORD pids[256], count, i;

	count = GetConsoleProcessList(pids, ARRAYSIZE(pids));
	ASSERT_U32_GT(count, 0);
	ASSERT_U32_LE(count, ARRAYSIZE(pids));
	for (i = 0; i < count; i++)
		if (pids[i] == pid)
			return 1;
	return 0;
}

static void
read_pipe(int fd, char *buf, size_t len, const char *marker)
{
	size_t used = strlen(buf);
	int n;

	while (marker == NULL || strstr(buf, marker) == NULL) {
		ASSERT_SIZE_T_LT(used + 1, len);
		n = read(fd, buf + used, (unsigned int)(len - used - 1));
		if (n == -1 && errno == EINTR)
			continue;
		ASSERT_INT_GE(n, 0);
		if (n == 0)
			break;
		used += n;
		buf[used] = '\0';
	}
	if (marker != NULL)
		ASSERT_PTR_NE(strstr(buf, marker), NULL);
}

static void
spawn_console_probe(short flags, int expect_parent_console)
{
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attr, *attrp = NULL;
	int in[2], out[2], err[2], status;
	pid_t pid;
	char cmd[MAX_PATH], out_buf[256] = "", err_buf[256] = "";
	char *argv[] = { NULL, "/d", "/s", "/c",
	    "echo spawn-ready&findstr /l spawn-input&>&2 echo spawn-error&exit 37",
	    NULL };

	ASSERT_U32_GT(GetSystemDirectoryA(cmd, MAX_PATH), 0);
	ASSERT_INT_EQ(strcat_s(cmd, MAX_PATH, "\\cmd.exe"), 0);
	argv[0] = cmd;

	ASSERT_INT_EQ(pipe(in), 0);
	ASSERT_INT_EQ(pipe(out), 0);
	ASSERT_INT_EQ(pipe(err), 0);
	ASSERT_INT_EQ(posix_spawn_file_actions_init(&actions), 0);
	ASSERT_INT_EQ(posix_spawn_file_actions_adddup2(&actions, in[0], STDIN_FILENO), 0);
	ASSERT_INT_EQ(posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO), 0);
	ASSERT_INT_EQ(posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO), 0);
	if (flags != 0) {
		ASSERT_INT_EQ(posix_spawnattr_init(&attr), 0);
		ASSERT_INT_EQ(posix_spawnattr_setflags(&attr, flags), 0);
		attrp = &attr;
	}

	ASSERT_INT_EQ(posix_spawn(&pid, cmd, &actions, attrp, argv, NULL), 0);
	posix_spawn_file_actions_destroy(&actions);
	if (attrp != NULL)
		posix_spawnattr_destroy(attrp);
	close(in[0]);
	close(out[1]);
	close(err[1]);

	/* cmd is attached to its console before it can write the first marker. */
	read_pipe(out[0], out_buf, sizeof(out_buf), "spawn-ready");
	ASSERT_INT_EQ(parent_console_has_process(pid), expect_parent_console);

	ASSERT_INT_EQ(write(in[1], "spawn-input\r\n", 13), 13);
	close(in[1]);
	read_pipe(out[0], out_buf, sizeof(out_buf), NULL);
	read_pipe(err[0], err_buf, sizeof(err_buf), NULL);
	close(out[0]);
	close(err[0]);
	ASSERT_INT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_INT_EQ(WEXITSTATUS(status), 37);

	ASSERT_PTR_NE(strstr(out_buf, "spawn-input"), NULL);
	ASSERT_PTR_EQ(strstr(out_buf, "spawn-error"), NULL);
	ASSERT_PTR_NE(strstr(err_buf, "spawn-error"), NULL);
	ASSERT_PTR_EQ(strstr(err_buf, "spawn-ready"), NULL);
}

void
test_posix_spawn_no_window()
{
	char *test_env = NULL;
	size_t len = 0;

	/* SSH_TEST_ENVIRONMENT independently adds CREATE_NO_WINDOW to every spawn. */
	_dupenv_s(&test_env, &len, "SSH_TEST_ENVIRONMENT");
	ASSERT_INT_EQ(_putenv_s("SSH_TEST_ENVIRONMENT", ""), 0);

	TEST_START("posix_spawn without attributes shares the parent console");
	spawn_console_probe(0, 1);
	TEST_DONE();

	TEST_START("posix_spawn with SETPGROUP shares the parent console");
	spawn_console_probe(POSIX_SPAWN_SETPGROUP, 1);
	TEST_DONE();

	TEST_START("posix_spawn with WIN32_NO_WINDOW does not share the parent console");
	spawn_console_probe(POSIX_SPAWN_WIN32_NO_WINDOW, 0);
	TEST_DONE();

	TEST_START("posix_spawn with WIN32_NO_WINDOW and SETPGROUP does not share the parent console");
	spawn_console_probe(POSIX_SPAWN_WIN32_NO_WINDOW | POSIX_SPAWN_SETPGROUP, 0);
	TEST_DONE();

	if (test_env != NULL) {
		_putenv_s("SSH_TEST_ENVIRONMENT", test_env);
		free(test_env);
	}
}

void
miscellaneous_tests()
{
	//test_ioctl();
	test_path_conversion_utilities();
	test_sanitizedpath();
	test_pw();
	test_realpath();
	test_statvfs();
	test_chroot();
	test_build_exec_command();
	test_build_commandline_string();
	test_posix_spawn_no_window();
}
