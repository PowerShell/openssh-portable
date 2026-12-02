#	$OpenBSD: multiplex.sh,v 1.41 2025/12/07 02:59:53 dtucker Exp $
#	Placed in the Public Domain.

tid="connection multiplexing"

if [ "$os" = "windows" ]; then
	# The Windows mux suite exercises named pipes and console handles.
	echo "skipped, covered by Multiplex.Tests.ps1 on Windows"
	exit 0
fi

trace "will use ProxyCommand $proxycmd"
make_tmpdir
CTL=${SSH_REGRESS_TMP}/ctl-sock

if config_defined DISABLE_FD_PASSING ; then
	skip "not supported on this platform (FD passing disabled)"
fi

P=3301  # test port

wait_for_mux_master_ready()
{
	for i in 1 2 3 4 5 6 7 8 9; do
		${SSH} -F $OBJ/ssh_config -S $CTL -Ocheck otherhost \
		    >/dev/null 2>&1 && return 0
		sleep $i
	done
	fatal "mux master never becomes ready"
}

maybe_add_scp_path_to_sshd
enable_all_kexes_in_sshd
start_sshd

start_mux_master()
{
	trace "start master, fork to background"
	${SSH} -Nn2 -MS$CTL -F $OBJ/ssh_config -E "$TEST_REGRESS_LOGFILE" \
	    -oSendEnv="_XXX_TEST" "$@" somehost 2>&1 &
	# NB. $SSH_PID will be killed by test-exec.sh:cleanup on fatal errors.
	SSH_PID=$!
	wait_for_mux_master_ready
}

# The harness sshd already listens here. A failed bind must not be recorded
# as a live forward or a subsequent mux request will falsely report success.
busy_forward="127.0.0.1:$PORT:127.0.0.1:$PORT"
start_mux_master -oExitOnForwardFailure=no -L "$busy_forward" -R "$busy_forward"
$SSH -F "$OBJ/ssh_config" -S "$CTL" -Oforward -L "$busy_forward" otherhost \
    >>"$TEST_REGRESS_LOGFILE" 2>&1 && fail "unbound local forward reported success"
$SSH -F "$OBJ/ssh_config" -S "$CTL" -Oforward -R "$busy_forward" otherhost \
    >>"$TEST_REGRESS_LOGFILE" 2>&1 && fail "unbound remote forward reported success"

# A live master can still open the session when an optional forward fails.
# The proxy would fail if the passenger attempted a second SSH connection.
for policy in no yes; do
	r=0
	$SSH -F "$OBJ/ssh_config" -S "$CTL" -oProxyCommand=false \
	    -oExitOnForwardFailure=$policy -L "$busy_forward" otherhost exit 42 || r=$?
	case "$policy:$r" in no:42|yes:255) ;; *) fail "forward failure ($policy): $r";; esac
done

verbose "test $tid: key listing with a live master"
$SSH -Z -F "$OBJ/ssh_config" -S "$CTL" otherhost exit 42 \
    >"$COPY" || fail "key listing opened a mux session"

verbose "test $tid: setenv"
trace "setenv over multiplexed connection"
_XXX_TEST=blah ${SSH} -F $OBJ/ssh_config -oSendEnv="_XXX_TEST" -S$CTL otherhost sh << 'EOF'
	test X"$_XXX_TEST" = X"blah"
EOF
if [ $? -ne 0 ]; then
	fail "environment not found"
fi

verbose "test $tid: envpass"
trace "env passing over multiplexed connection"
${SSH} -F $OBJ/ssh_config -oSetEnv="_XXX_TEST=foo" -S$CTL otherhost sh << 'EOF'
	test X"$_XXX_TEST" = X"foo"
EOF
if [ $? -ne 0 ]; then
	fail "environment not found"
fi

for mode in "" "-Oproxy"; do
	verbose "test $tid: transfer $mode"
	rm -f ${COPY}
	trace "ssh transfer over $mode multiplexed connection and check result"
	${SSH} $mode -F $OBJ/ssh_config -S$CTL otherhost cat ${DATA} > ${COPY}
	test -f ${COPY}		|| fail "ssh -Sctl: failed copy ${DATA}" 
	cmp ${DATA} ${COPY}	|| fail "ssh -Sctl: corrupted copy of ${DATA}"

	rm -f ${COPY}
	trace "ssh transfer over $mode multiplexed connection and check result"
	${SSH} $mode -F $OBJ/ssh_config -S $CTL otherhost cat ${DATA} > ${COPY}
	test -f ${COPY}		|| fail "ssh -S ctl: failed copy ${DATA}" 
	cmp ${DATA} ${COPY}	|| fail "ssh -S ctl: corrupted copy of ${DATA}"
done

rm -f ${COPY}
trace "sftp transfer over multiplexed connection and check result"
echo "get ${DATA} ${COPY}" | \
	${SFTP} -S ${SSH} -F $OBJ/ssh_config -oControlPath=$CTL otherhost >>$TEST_REGRESS_LOGFILE 2>&1
test -f ${COPY}			|| fail "sftp: failed copy ${DATA}" 
cmp ${DATA} ${COPY}		|| fail "sftp: corrupted copy of ${DATA}"

rm -f ${COPY}
trace "scp transfer over multiplexed connection and check result"
${SCP} -S ${SSH} -F $OBJ/ssh_config -oControlPath=$CTL otherhost:${DATA} ${COPY} >>$TEST_REGRESS_LOGFILE 2>&1
test -f ${COPY}			|| fail "scp: failed copy ${DATA}" 
cmp ${DATA} ${COPY}		|| fail "scp: corrupted copy of ${DATA}"

rm -f ${COPY}
verbose "test $tid: forward"
trace "forward over TCP/IP and check result"
$NC -N -l 127.0.0.1 $((${PORT} + 1)) < ${DATA} >`ssh_logfile nc` &
netcat_pid=$!
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L127.0.0.1:$((${PORT} + 2)):127.0.0.1:$((${PORT} + 1)) otherhost >>$TEST_SSH_LOGFILE 2>&1
sleep 1  # XXX remove once race fixed
$NC 127.0.0.1 $((${PORT} + 2)) < /dev/null > ${COPY}
cmp ${DATA} ${COPY}		|| fail "ssh: corrupted copy of ${DATA}"
kill $netcat_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd

trace "forward over UNIX and check result"
$NC -N -Ul $OBJ/unix-1.fwd < ${DATA} > /dev/null &
netcat_pid=$!
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L$OBJ/unix-2.fwd:$OBJ/unix-1.fwd otherhost >>$TEST_SSH_LOGFILE 2>&1
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R$OBJ/unix-3.fwd:$OBJ/unix-2.fwd otherhost >>$TEST_SSH_LOGFILE 2>&1
sleep 1  # XXX remove once race fixed
$NC -U $OBJ/unix-3.fwd < /dev/null > ${COPY}
cmp ${DATA} ${COPY}		|| fail "ssh: corrupted copy of ${DATA}"
kill $netcat_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd

for s in 0 1 4 5 44; do
   for mode in "" "-Oproxy"; do
	trace "exit status $s over multiplexed connection ($mode)"
	verbose "test $tid: status $s ($mode)"
	${SSH} -F $OBJ/ssh_config -S $CTL $mode otherhost exit $s
	r=$?
	if [ $r -ne $s ]; then
		fail "exit code mismatch: $r != $s"
	fi

	# same with early close of stdout/err
	trace "exit status $s with early close over multiplexed connection ($mode)"
	${SSH} -F $OBJ/ssh_config -S $CTL -n $mode otherhost \
                exec sh -c \'"sleep 2; exec > /dev/null 2>&1; sleep 3; exit $s"\'
	r=$?
	if [ $r -ne $s ]; then
		fail "exit code (with sleep) mismatch: $r != $s"
	fi
   done
done

verbose "test $tid: cmd check"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocheck otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "check command failed" 

verbose "test $tid: cmd forward local (TCP)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L $P:localhost:$PORT otherhost \
     || fail "request local forward failed"
sleep 1  # XXX remove once race fixed
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     || fail "connect to local forward port failed"
# This local listener occupies the remote bind address on the loopback test
# server. The later remote forward to $PORT must use its new destination.
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R $P:localhost:1 otherhost \
     >>"$TEST_REGRESS_LOGFILE" 2>&1 && fail "occupied remote port reported success"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L $P:localhost:$PORT otherhost \
     || fail "cancel local forward failed"
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     && fail "local forward port still listening"

verbose "test $tid: cmd forward remote (TCP)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R $P:localhost:$PORT otherhost \
     || fail "request remote forward failed"
sleep 1  # XXX remove once race fixed
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     || fail "connect to remote forwarded port failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R $P:localhost:$PORT otherhost \
     || fail "cancel remote forward failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R $P:localhost:$PORT otherhost \
     >>"$TEST_REGRESS_LOGFILE" 2>&1 && fail "absent remote forward cancelled"
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     && fail "remote forward port still listening"

verbose "test $tid: cmd forward local (UNIX)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "request local forward failed"
sleep 1  # XXX remove once race fixed
echo "" | $NC -U $OBJ/unix-1.fwd | \
    grep "Invalid SSH identification string" >/dev/null 2>&1 \
     || fail "connect to local forward path failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "cancel local forward failed"
N=$(echo "xyzzy" | $NC -U $OBJ/unix-1.fwd 2>&1 | grep "xyzzy" | wc -l)
test ${N} -eq 0 || fail "local forward path still listening"
rm -f $OBJ/unix-1.fwd

verbose "test $tid: cmd forward remote (UNIX)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "request remote forward failed"
sleep 1  # XXX remove once race fixed
echo "" | $NC -U $OBJ/unix-1.fwd | \
    grep "Invalid SSH identification string" >/dev/null 2>&1 \
     || fail "connect to remote forwarded path failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "cancel remote forward failed"
N=$(echo "xyzzy" | $NC -U $OBJ/unix-1.fwd 2>&1 | grep "xyzzy" | wc -l)
test ${N} -eq 0 || fail "remote forward path still listening"
rm -f $OBJ/unix-1.fwd

verbose "test $tid: cmd conninfo"
conninfo=`${SSH} -F $OBJ/ssh_config -S $CTL -Oconninfo otherhost` \
     || fail "request remote forward failed"
if ! echo "$conninfo" | egrep -- "-> 127.0.0.1:$port" >/dev/null; then
       fail "conninfo"
fi

verbose "test $tid: cmd exit"
${SSH} -F $OBJ/ssh_config -S $CTL -Oexit otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send exit command failed" 

# Wait for master to exit
wait $SSH_PID
kill -0 $SSH_PID >/dev/null 2>&1 && fail "exit command failed"

# Enable compression and alternative kex for next conninfo test.
if $SSH -Q compression | grep zlib@openssh.com >/dev/null; then
	compression=yes
else
	compression=no
fi
echo compression $compression >>$OBJ/ssh_config
echo kexalgorithms curve25519-sha256 >>$OBJ/ssh_config
echo ciphers aes128-ctr >>$OBJ/ssh_config

# Restart master and test -O stop command with master using -N
verbose "test $tid: cmd stop"
trace "restart master, fork to background"
# Pause only this master's transport. Mux control requests remain serviceable
# while the server's reply to the first forwarding request is held back.
proxy=$SSH_REGRESS_TMP/forward-proxy
masterlog=$SSH_REGRESS_TMP/forward-master.log
cat >"$proxy" <<EOF
echo \$\$ >"$proxy.pid"
exec "$NC" 127.0.0.1 $PORT
EOF
start_mux_master -vvv -E "$masterlog" -o "ProxyCommand=sh \"$proxy\""
proxy_pid=$(cat "$proxy.pid") || fatal "missing proxy pid"
kill -STOP "$proxy_pid" || fatal "could not pause forward confirmation"
# Bound a failing run even if a control request unexpectedly waits for the reply.
(sleep 15; kill -CONT "$proxy_pid" 2>/dev/null) &
watchdog=$!
fwd=127.0.0.1:0:localhost:$PORT
${SSH} -F "$OBJ/ssh_config" -S "$CTL" -Oforward -R "$fwd" otherhost \
    >"$COPY" 2>>"$TEST_REGRESS_LOGFILE" &
request=$!
for i in 1 2 3 4 5; do
	grep 'request remote forward 127.0.0.1:0' "$masterlog" >/dev/null && break
	sleep 1
done
grep 'request remote forward 127.0.0.1:0' "$masterlog" >/dev/null ||
    fatal "master did not receive the first remote forward"
for op in forward cancel; do
	${SSH} -E "$proxy.$op.log" -F "$OBJ/ssh_config" -S "$CTL" \
	    -O"$op" -R "$fwd" otherhost >"$proxy.result" \
	    && fail "$op succeeded before confirmation"
	grep 'request pending' "$proxy.$op.log" >/dev/null || fail "$op missed pending forward"
done
kill -CONT "$proxy_pid"
kill "$watchdog" 2>/dev/null
wait "$watchdog" 2>/dev/null
wait "$request" || fail "original remote forward failed"
allocated=$(cat "$COPY")
case "$allocated" in ''|0|*[!0-9]*) fail "invalid allocated port: $allocated";; esac
again=$(${SSH} -F "$OBJ/ssh_config" -S "$CTL" -Oforward -R "$fwd" otherhost) \
    || fail "confirmed forward could not be reused"
test "$again" = "$allocated" || fail "confirmed port changed"
${SSH} -F "$OBJ/ssh_config" -S "$CTL" -Ocancel -R "$fwd" otherhost \
    || fail "confirmed forward could not be cancelled"

verbose "test $tid: cmd conninfo algos"
conninfo=`${SSH} -F $OBJ/ssh_config -S $CTL -Oconninfo otherhost` \
     || fail "request remote forward failed"
if echo "$conninfo" | grep "kexalgorithm curve25519-sha256" >/dev/null &&
    echo "$conninfo" | grep "cipher aes128-ctr" >/dev/null; then
	trace "ok conninfo algos"
else
	fail "conninfo algos"
fi
if [ "$compression" = "yes" ]; then
	verbose "test $tid: cmd conninfo compression"
	if echo "$conninfo" | grep "compression zlib" >/dev/null &&
	    echo "$conninfo" | grep "compressed" >/dev/null; then
		trace "ok conninfo compression"
	else
		fail "conninfo compression"
	fi
fi

# Wait for a passenger on this master before stopping its listener.
ready=$SSH_REGRESS_TMP/passenger-ready
${SSH} -F "$OBJ/ssh_config" -S "$CTL" -oProxyCommand=false otherhost \
    "echo ready; sleep 3" >"$ready" 2>>"$TEST_REGRESS_LOGFILE" &
SLEEP_PID=$!
for i in 1 2 3 4 5; do
	grep -q '^ready$' "$ready" && break
	sleep 1
done
grep -q '^ready$' "$ready" || fail "passenger did not start on the master"
${SSH} -F$OBJ/ssh_config -S$CTL -Ostop otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send stop command failed"

# wait until both long-running command and master have exited.
wait "$SLEEP_PID" || fail "waiting for concurrent command"
# A foreground -N master has no remote session exit status (-1 / 255).
wait "$SSH_PID" || test "$?" -eq 255 || fail "waiting for master stop"
kill -0 $SSH_PID >/dev/null 2>&1 && fatal "stop command failed"
SSH_PID="" # Already gone, so don't kill in cleanup

trace "a refused mux session must not start a second login"
start_mux_master -o "ProxyCommand=$SSHD -i -f $OBJ/sshd_proxy -oMaxSessions=0"
log=$SSH_REGRESS_TMP/refused-session.log
$SSH -vv -E "$log" -n -F "$OBJ/ssh_config" -S "$CTL" -oProxyCommand=false \
    otherhost true && fail "master unexpectedly accepted session"
grep 'session request failed' "$log" >/dev/null || fail "expected mux refusal"
grep 'Executing proxy command' "$log" >/dev/null && fail "refused session retried"
$SSH -F "$OBJ/ssh_config" -S "$CTL" -Oexit otherhost || fail "master exit failed"
wait "$SSH_PID" || test "$?" -eq 255 || fail "waiting for refusing master"
SSH_PID=""

