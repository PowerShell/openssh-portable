If ($PSVersiontable.PSVersion.Major -le 2) {$PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path}
Import-Module $PSScriptRoot\CommonUtils.psm1 -Force
$tC = 1
$tI = 0
$suite = "multiplex"

Describe "E2E scenarios for connection multiplexing (ControlMaster)" -Tags "CI" {
    BeforeAll {
        if($OpenSSHTestInfo -eq $null)
        {
            Throw "`$OpenSSHTestInfo is null. Please run Set-OpenSSHTestEnvironment to set test environments."
        }

        $port = $OpenSSHTestInfo["Port"]

        $testDir = Join-Path $OpenSSHTestInfo["TestDataPath"] $suite
        if(-not (Test-Path $testDir))
        {
            $null = New-Item $testDir -ItemType directory -Force -ErrorAction SilentlyContinue
        }
        # Non-interactive commands require Enter before returning on PS 2.
        $skip = $IsWindows -and ($PSVersionTable.PSVersion.Major -le 2)

        $controlPath = Join-Path $testDir "mux_ctl"
        $sshExe = (Get-Command ssh).Source
        $script:masterProc = $null

        function Start-MuxClient
        {
            param([string]$FilePath, [string[]]$ArgumentList,
                [string]$RedirectStandardInput, [string]$RedirectStandardOutput,
                [string]$RedirectStandardError)
            $client = Start-Process @PSBoundParameters -WindowStyle Hidden -PassThru
            # Windows PowerShell needs an open process handle to retain ExitCode.
            $null = $client.Handle
            return $client
        }

        function Wait-MuxClient
        {
            param($Process, [int]$Timeout = 30000)
            if (-not $Process.WaitForExit($Timeout)) {
                Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
                throw "Mux client $($Process.Id) timed out"
            }
            $Process.ExitCode | Should Be 0
        }

        function Assert-MuxSession
        {
            param([string]$Log)
            $Log | Should Contain "master session id"
            $Log | Should Not Contain "opening a separate connection"
        }

        function Invoke-MuxRedirect {
            param([string]$ClientArguments, [int]$Copies = 1, [int]$Padding = 32768,
                [uint32]$Access = 0x40000000, [switch]$SharedPipe)
            $prefix = "existing-prefix`r`n"
            [IO.File]::WriteAllText($stdoutFile, $prefix + (' ' * $Padding) + 'existing-tail')
            $argsFile = Join-Path $testDir 'redirect-arguments.txt'
            [IO.File]::WriteAllText($argsFile, $ClientArguments)
            $helper = Join-Path $PSScriptRoot 'utilities\Invoke-MuxRedirect.ps1'
            $extra = @()
            if ($SharedPipe) { $extra += '-SharedPipe' }
            powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $helper $sshExe $stdoutFile $argsFile $prefix.Length $Copies $Access @extra
        }

        function Start-MuxMaster
        {
            param([string]$MasterLog)

            $script:masterProc = Start-Process -FilePath $sshExe `
                -ArgumentList "-M", "-N", "-S", "`"$controlPath`"", "test_target" `
                -WindowStyle Hidden -RedirectStandardError $MasterLog -PassThru

            # wait until the master answers control requests
            $deadline = (Get-Date).AddSeconds(30)
            while ((Get-Date) -lt $deadline)
            {
                ssh -S $controlPath -O check test_target 2>$null
                if ($LASTEXITCODE -eq 0) { return $true }
                if ($script:masterProc.HasExited) { return $false }
                Start-Sleep -Milliseconds 500
            }
            return $false
        }

        function Stop-MuxMaster
        {
            if ($script:masterProc -eq $null) { return }
            ssh -S $controlPath -O exit test_target 2>$null
            if (-not $script:masterProc.WaitForExit(10000))
            {
                Stop-Process -Id $script:masterProc.Id -Force -ErrorAction SilentlyContinue
            }
            $script:masterProc = $null
        }
    }

    AfterAll {
        Stop-MuxMaster
    }

    BeforeEach {
        $stderrFile=Join-Path $testDir "$tC.$tI.stderr.txt"
        $stdoutFile=Join-Path $testDir "$tC.$tI.stdout.txt"
        $logFile = Join-Path $testDir "$tC.$tI.log.txt"
    }
    AfterEach {$tI++;}

    Context "$tC - mux master lifecycle and sessions" {
        BeforeAll {$tI=1}
        AfterAll{$tC++}

        It "$tC.$tI - master starts and answers -O check" -skip:$skip {
            Start-MuxMaster -MasterLog $logFile | Should Be $true
            iex "cmd /c `"ssh -S $controlPath -O check test_target 2> $stderrFile`""
            $LASTEXITCODE | Should Be 0
            $stderrFile | Should Contain "Master running"
        }

        It "$tC.$tI - remote command through master returns output" -skip:$skip {
            ssh -v -S $controlPath test_target echo mux-session-1234 2>$stderrFile | Set-Content $stdoutFile
            $stdoutFile | Should Contain "mux-session-1234"
            Assert-MuxSession $stderrFile
        }

        It "$tC.$tI - exit codes propagate through master" -skip:$skip {
            foreach ($i in (0,1,4,5,44)) {
                ssh -v -S $controlPath test_target exit $i 2>$stderrFile
                $LASTEXITCODE | Should Be $i
                Assert-MuxSession $stderrFile
            }
        }

        It "$tC.$tI - stdin passes through master" -skip:$skip {
            iex "cmd /c `"echo mux-stdin-data | ssh -v -S $controlPath test_target findstr mux-stdin > $stdoutFile 2> $stderrFile`""
            $stdoutFile | Should Contain "mux-stdin-data"
            Assert-MuxSession $stderrFile
        }

        It "$tC.$tI - sessions share the master's single TCP connection" -skip:$skip {
            ssh -v -S $controlPath test_target echo again 2>$stderrFile | Set-Content $stdoutFile
            $stdoutFile | Should Contain "again"
            Assert-MuxSession $stderrFile
            $conns = @(Get-NetTCPConnection -OwningProcess $script:masterProc.Id -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -eq $port })
            $conns.Count | Should Be 1
        }

        It "$tC.$tI - -O forward adds a working local forwarding" -skip:$skip {
            # Reserve an ephemeral candidate and retry if another process wins it.
            for ($attempt = 0; $attempt -lt 5; $attempt++) {
                $reservation = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
                $reservation.Start()
                $fwdPort = $reservation.LocalEndpoint.Port
                $reservation.Stop()
                ssh -S $controlPath -O forward -L "$($fwdPort):127.0.0.1:$port" test_target 2>$stderrFile
                if ($LASTEXITCODE -eq 0) { break }
            }
            $LASTEXITCODE | Should Be 0
            # the tunnel targets the test sshd; reading its banner proves end-to-end flow
            $client = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $fwdPort)
            $stream = $client.GetStream()
            $stream.ReadTimeout = 10000
            $buf = New-Object byte[] 64
            $read = $stream.Read($buf, 0, 64)
            $client.Close()
            $banner = [System.Text.Encoding]::ASCII.GetString($buf, 0, $read)
            $banner | Should Match "^SSH-2.0-"
        }

        It "$tC.$tI - tty session multiplexes through the master" -skip:$skip {
            # -tt forces a pty; on Windows this now runs over the master
            # instead of falling back to a separate connection. The proof of
            # multiplexing is the client's own debug output (a master session
            # id is assigned and no fallback message is emitted). The remote
            # command's pty output is NOT asserted here: capturing a forced
            # pty's stdout under redirection is unreliable headless (the
            # interactive Terminal test is skipped in CI for the same reason).
            iex "cmd /c `"ssh -v -tt -S $controlPath test_target echo tty-mux-ok 2> $stderrFile`""
            $stderrFile | Should Contain "master session id"
            $stderrFile | Should Not Contain "opening a separate connection"
        }

        It "$tC.$tI - second master on the same ControlPath degrades gracefully" -skip:$skip {
            # muxserver_listen() must detect the busy pipe, disable multiplexing
            # for the second client and run its session over its own connection
            iex "cmd /c `"ssh -M -S $controlPath test_target echo second-master-ok > $stdoutFile 2> $stderrFile`""
            $stdoutFile | Should Contain "second-master-ok"
            $stderrFile | Should Contain "already exists, disabling multiplexing"
            # first master is unaffected
            ssh -S $controlPath -O check test_target 2>$null
            $LASTEXITCODE | Should Be 0
        }

        It "$tC.$tI - -O exit shuts the master down" -skip:$skip {
            iex "cmd /c `"ssh -S $controlPath -O exit test_target 2> $stderrFile`""
            $stderrFile | Should Contain "Exit request sent"
            $script:masterProc.WaitForExit(10000) | Should Be $true
            $script:masterProc = $null
            # control requests must now fail
            ssh -S $controlPath -O check test_target 2>$null
            $LASTEXITCODE | Should Not Be 0
        }
    }

    Context "$tC - graceful degradation without a master" {
        BeforeAll {$tI=1}
        AfterAll{$tC++}

        It "$tC.$tI - ControlPath with no master falls back to a direct connection" -skip:$skip {
            ssh -S $controlPath test_target echo no-master-fallback | Set-Content $stdoutFile
            $stdoutFile | Should Contain "no-master-fallback"
        }

        It "$tC.$tI - ControlMaster auto without a master connects directly" -skip:$skip {
            ssh -o ControlMaster=auto -o ControlPersist=no -S $controlPath test_target echo auto-ok | Set-Content $stdoutFile
            $stdoutFile | Should Contain "auto-ok"
            # ControlPersist=no: no master may linger
            Stop-MuxMaster
        }
    }

    Context "$tC - ControlPersist auto-spawned master" {
        BeforeAll {
            $tI=1
            $cpPath = Join-Path $testDir "cp_ctl"
            # ControlPersist=yes: the auto-started master persists until -O exit
            # (a numeric timeout would risk expiring mid-test)
            $cpOpts = "-o", "ControlMaster=auto", "-o", "ControlPersist=yes",
                "-o", "ControlPath=`"$cpPath`""
        }
        AfterAll {
            # make sure the persistent master does not leak between runs
            ssh -o ControlPath="$cpPath" -O exit test_target 2>$null
            $tC++
        }

        # Windows has no fork(), so ControlPersist auto-starts a separate master
        # process (which authenticates itself) and connects to it as a client.
        It "$tC.$tI - first connection auto-starts a persistent master" -skip:$skip {
            # Start-Process (own console) so the spawned master does not block us
            $p = Start-MuxClient -FilePath $sshExe `
                -ArgumentList ($cpOpts + @("-v", "test_target", "echo cp-first")) `
                -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
            Wait-MuxClient $p
            $stdoutFile | Should Contain "cp-first"
            Assert-MuxSession $stderrFile
            # the master should have persisted and answer control requests
            ssh -o ControlPath="$cpPath" -O check test_target 2>$null
            $LASTEXITCODE | Should Be 0
        }

        It "$tC.$tI - subsequent connection reuses the persistent master" -skip:$skip {
            $p = Start-MuxClient -FilePath $sshExe `
                -ArgumentList @("-v", "-o", "ControlPath=`"$cpPath`"", "test_target", "echo cp-reuse") `
                -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
            Wait-MuxClient $p 20000
            $stdoutFile | Should Contain "cp-reuse"
            Assert-MuxSession $stderrFile
        }

        It "$tC.$tI - -O exit stops the persistent master" -skip:$skip {
            iex "cmd /c `"ssh -o ControlPath=$cpPath -O exit test_target 2> $stderrFile`""
            $stderrFile | Should Contain "Exit request sent"
            ssh -o ControlPath="$cpPath" -O check test_target 2>$null
            $LASTEXITCODE | Should Not Be 0
        }
    }

    Context "$tC - mux safety regressions" {
        BeforeAll {$tI=1}
        AfterAll {$tC++}

        It "$tC.$tI - control endpoint cleanup preserves a regular file" -skip:$skip {
            "sentinel-$PID" | Set-Content $controlPath
            try {
                foreach ($operation in @("exit", "stop")) {
                    Start-MuxMaster -MasterLog $logFile | Should Be $true
                    ssh -S $controlPath -O $operation test_target 2>$null
                    $LASTEXITCODE | Should Be 0
                    if ($operation -eq "exit") {
                        $script:masterProc.WaitForExit(10000) | Should Be $true
                    }
                    Stop-MuxMaster
                    (Get-Content $controlPath) | Should Be "sentinel-$PID"
                }
            } finally {
                Stop-MuxMaster
                Remove-Item -LiteralPath $controlPath -ErrorAction SilentlyContinue
            }
        }

        It "$tC.$tI - autoask never becomes an unprompted persistent master" -skip:$skip {
            ssh -v -o BatchMode=yes -o ControlMaster=autoask -o ControlPersist=yes `
                -S $controlPath test_target echo consent-preserved 2>$stderrFile | Set-Content $stdoutFile
            $stdoutFile | Should Contain "consent-preserved"
            $stderrFile | Should Contain "using a direct connection"
            ssh -S $controlPath -O check test_target 2>$null
            $LASTEXITCODE | Should Not Be 0
        }

        It "$tC.$tI - subsystem startup persists and SFTP reuses the master" -skip:$skip {
            $batch = Join-Path $testDir "mux-sftp.batch"
            $inputFile = Join-Path $testDir "mux-sftp-init"
            "pwd`nquit" | Set-Content $batch -Encoding ASCII
            # SFTP v3 INIT followed by EOF: no remote filesystem changes.
            [System.IO.File]::WriteAllBytes($inputFile, [byte[]](0,0,0,5,1,0,0,0,3))
            try {
                # sftp/scp force ControlMaster=no on every platform. Exercise
                # explicit ssh -s startup, then the utilities' reuse path.
                $p = Start-MuxClient -FilePath $sshExe `
                    -ArgumentList @("-v", "-oControlMaster=auto", "-oControlPersist=30", `
                        "-S", "`"$controlPath`"", "-s", "test_target", "sftp") `
                    -RedirectStandardInput $inputFile `
                    -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
                Wait-MuxClient $p
                Assert-MuxSession $stderrFile
                $p = Start-MuxClient -FilePath (Join-Path (Split-Path $sshExe) "sftp.exe") `
                    -ArgumentList @("-v", "-b", "`"$batch`"", "-oControlMaster=auto", `
                        "-oControlPersist=30", "-oControlPath=`"$controlPath`"", "test_target") `
                    -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
                Wait-MuxClient $p
                Assert-MuxSession $stderrFile
                ssh -S $controlPath -O check test_target 2>$null
                $LASTEXITCODE | Should Be 0
                ssh -v -S $controlPath test_target echo after-sftp 2>$stderrFile | Set-Content $stdoutFile
                $stdoutFile | Should Contain "after-sftp"
                Assert-MuxSession $stderrFile
            } finally {
                ssh -S $controlPath -O exit test_target 2>$null
                Remove-Item -LiteralPath $batch -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $inputFile -ErrorAction SilentlyContinue
            }
        }

        It "$tC.$tI - explicit persistent master runs LocalCommand once and hides passenger arguments" -skip:$skip {
            $marker = "mux-argv-$PID"
            try {
                $result = ssh -M -o ControlPersist=30 -o "PermitLocalCommand yes" -o "LocalCommand echo hook-ran" -S $controlPath test_target echo $marker
                $LASTEXITCODE | Should Be 0
                @($result | Where-Object { $_ -eq "hook-ran" }).Count | Should Be 1
                @($result | Where-Object { $_ -eq $marker }).Count | Should Be 1
                $check = (ssh -S $controlPath -O check test_target 2>&1 | Out-String)
                $LASTEXITCODE | Should Be 0
                $check | Should Match 'pid=(\d+)'
                $masterId = [int][regex]::Match($check, 'pid=(\d+)').Groups[1].Value
                $master = Get-CimInstance Win32_Process -Filter "ProcessId=$masterId"
                $master.CommandLine | Should Match 'ssh(\.exe)?'
                $master.CommandLine | Should Not Match $marker
            } finally {
                ssh -S $controlPath -O exit test_target 2>$null
            }
        }

        It "$tC.$tI - an explicit master collision runs LocalCommand only on the direct connection" -skip:$skip {
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                $result = ssh -M -oControlPersist=30 -oPermitLocalCommand=yes -o "LocalCommand echo hook-ran" -S $controlPath test_target echo direct-ok
                $LASTEXITCODE | Should Be 0
                @($result | Where-Object { $_ -eq "hook-ran" }).Count | Should Be 1
                @($result | Where-Object { $_ -eq "direct-ok" }).Count | Should Be 1
                $check = ssh -S $controlPath -O check test_target 2>&1 | Out-String
                $check | Should Match "pid=$($script:masterProc.Id)\)"
            } finally {
                Stop-MuxMaster
            }
        }

        It "$tC.$tI - changed destination, forwarding or authentication policy cancels startup" -skip:$skip {
            Push-Location $testDir
            try {
                @('@echo off', 'if exist mux-target-seen exit /b 0', 'echo first>mux-target-seen', 'exit /b 1') | Set-Content mux-target.cmd -Encoding ASCII
                foreach ($setting in 'ControlPath mux-alternate', 'HostName localhost', 'HostKeyAlias test_target',
                    'LocalForward 127.0.0.1:4242 127.0.0.1:22', 'StrictHostKeyChecking yes') {
                    Remove-Item -LiteralPath mux-target-seen -ErrorAction SilentlyContinue
                    @('Match exec "mux-target.cmd"', " $setting", 'Host *', ' HostName 127.0.0.1',
                      ' ControlMaster auto', ' ControlPersist 30', ' ControlPath mux-original') | Set-Content mux-target.conf -Encoding ASCII
                    ssh -v -F mux-target.conf -p $port -oBatchMode=yes test_target echo unexpected 2>$stderrFile
                    $LASTEXITCODE | Should Be 255
                    $stderrFile | Should Contain "configuration changed during startup"
                    $stderrFile | Should Not Contain "Authenticating to "
                    foreach ($path in 'mux-original', 'mux-alternate') {
                        ssh -S $path -O check test_target 2>$null
                        $LASTEXITCODE | Should Be 255
                    }
                }
            } finally {
                foreach ($path in 'mux-original', 'mux-alternate') {
                    ssh -S $path -O exit test_target 2>$null
                }
                Remove-Item -LiteralPath mux-target.cmd,mux-target.conf,mux-target-seen -ErrorAction SilentlyContinue
                Pop-Location
            }
        }

        It "$tC.$tI - forwarding-only startup opens no remote session" -skip:$skip {
            try {
                $argsN = @("-v", "-n", "-N", "-oControlMaster=auto", "-oControlPersist=30", "-S", ('"{0}"' -f $controlPath), "test_target")
                $p = Start-MuxClient $sshExe -ArgumentList $argsN -RedirectStandardError $stderrFile
                Wait-MuxClient $p
                $stderrFile | Should Not Contain "master session id"
                ssh -S $controlPath -O check test_target 2>$null
                $LASTEXITCODE | Should Be 0
            } finally {
                ssh -S $controlPath -O exit test_target 2>$null
            }
        }

        It "$tC.$tI - a child that resolves autoask refuses unattended startup" -skip:$skip {
            Push-Location $testDir
            try {
                @('@echo off', 'if exist mux-policy-seen exit /b 0', 'echo first>mux-policy-seen', 'exit /b 1') | Set-Content mux-policy.cmd -Encoding ASCII
                @('Match exec "mux-policy.cmd"', ' ControlMaster autoask', 'Host *', ' ControlMaster auto', ' ControlPersist 30') | Set-Content mux-policy.conf -Encoding ASCII
                Remove-Item -LiteralPath mux-policy-seen -ErrorAction SilentlyContinue
                ssh -F mux-policy.conf -p $port -oBatchMode=yes -S $controlPath 127.0.0.1 echo unexpected 2>$stderrFile
                $LASTEXITCODE | Should Be 255
                $stderrFile | Should Contain "configuration changed during startup"
            } finally {
                Remove-Item -LiteralPath mux-policy.cmd,mux-policy.conf,mux-policy-seen -ErrorAction SilentlyContinue
                Pop-Location
            }
        }

        It "$tC.$tI - key listing stays local with or without a running master" -skip:$skip {
            $opts = @("-Z", "-v", "-n", "-F", "NUL", "-oIdentityFile=none", "-oIdentityAgent=none",
                "-oControlMaster=auto", "-oControlPersist=30", "-S", $controlPath, "127.0.0.1", "echo", "unexpected-session")
            try {
                $result = ssh @opts 2>$stderrFile
                $LASTEXITCODE | Should Be 0
                @($result | Where-Object { $_ }).Count | Should Be 0
                ssh -S $controlPath -O check test_target 2>$null
                $LASTEXITCODE | Should Be 255
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                $result = ssh @opts 2>$stderrFile
                $LASTEXITCODE | Should Be 0
                @($result | Where-Object { $_ }).Count | Should Be 0
                $stderrFile | Should Not Contain "master session id"
            } finally {
                Stop-MuxMaster
            }
        }

        It "$tC.$tI - a failed startup bind can be retried on the same master" -skip:$skip {
            $busy = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
            $probe = $null
            try {
                $busy.ExclusiveAddressUse = $true
                $busy.Start()
                $listenPort = $busy.LocalEndpoint.Port
                $forward = "127.0.0.1:$($listenPort):127.0.0.1:$port"
                ssh -oControlMaster=auto -oControlPersist=30 -oExitOnForwardFailure=no -S $controlPath -L $forward test_target echo initial 2>$stderrFile
                $LASTEXITCODE | Should Be 0
                $stderrFile | Should Contain "Could not request local forwarding"
                $busy.Stop()
                ssh -S $controlPath -O forward -L $forward test_target
                $LASTEXITCODE | Should Be 0
                $probe = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $listenPort)
                $stream = $probe.GetStream()
                $stream.ReadTimeout = 5000
                $stream.ReadByte() | Should Be 83 # S in SSH-2.0
            } finally {
                if ($probe) { $probe.Close() }
                $busy.Stop()
                ssh -S $controlPath -O exit test_target 2>$null
            }
        }

        It "$tC.$tI - a refused forward honors ExitOnForwardFailure on the original master" -skip:$skip {
            $busy = $null
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                # sshd allows address reuse, so reserve our own port for both refusals.
                $busy = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
                $busy.ExclusiveAddressUse = $true
                $busy.Start()
                $opts = @('-v', '-S', $controlPath, '-L', "127.0.0.1:$($busy.LocalEndpoint.Port):127.0.0.1:$port",
                    '-o', 'ProxyCommand=cmd /c exit 1')
                foreach ($policy in 'no','yes') {
                    ssh @opts -o "ExitOnForwardFailure=$policy" test_target exit 42 2>$stderrFile
                    if ($policy -eq 'no') {
                        $LASTEXITCODE | Should Be 42
                        Assert-MuxSession $stderrFile
                    } else { $LASTEXITCODE | Should Be 255 }
                    $stderrFile | Should Contain 'master forward request failed'
                    $stderrFile | Should Not Contain 'Executing proxy command'
                }
            } finally {
                if ($busy) { $busy.Stop() }
                Stop-MuxMaster
            }
        }

        It "$tC.$tI - retrying a refused remote forward uses the new destination" -skip:$skip {
            $busy = $null
            $probe = $null
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                # Create the reservation after the master so it cannot inherit the socket.
                $busy = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
                $busy.ExclusiveAddressUse = $true
                $busy.Start()
                $listenPort = $busy.LocalEndpoint.Port
                $endpoint = "127.0.0.1:$($listenPort)"
                ssh -S $controlPath -O forward -R "${endpoint}:127.0.0.1:1" test_target 2>$stderrFile
                $LASTEXITCODE | Should Be 255
                $busy.Stop()
                ssh -S $controlPath -O forward -R "${endpoint}:127.0.0.1:$port" test_target
                $LASTEXITCODE | Should Be 0
                $probe = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $listenPort)
                $stream = $probe.GetStream()
                $stream.ReadTimeout = 5000
                $stream.ReadByte() | Should Be 83 # SSH banner from the retried destination
            } finally {
                if ($probe) { $probe.Close() }
                if ($busy) { $busy.Stop() }
                Stop-MuxMaster
            }
        }

        It "$tC.$tI - proxy diagnostics reach the passenger on startup failure" -skip:$skip {
            ssh -F NUL -S $controlPath -oControlMaster=auto -oControlPersist=30 -oBatchMode=yes -oConnectTimeout=3 -o "ProxyCommand=cmd.exe /d /c echo mux-proxy-diagnostic 1>&2" 127.0.0.1 2>$stderrFile
            $LASTEXITCODE | Should Be 255
            $stderrFile | Should Contain "^mux-proxy-diagnostic"
        }

        It "$tC.$tI - replacing stdout keeps stderr usable when both inherit the same pipe handle" -skip:$skip {
            Invoke-MuxRedirect '-nv -S none test_target echo pipe-output' -SharedPipe
            $LASTEXITCODE | Should Be 0
            $stdoutFile | Should Contain '^pipe-output\s*$'
            $stdoutFile | Should Contain 'Exit status 0'
        }

        It "$tC.$tI - shared overlapped stdout and stderr preserve the passenger file position" -skip:$skip {
            try {
                $scriptText = "[Console]::Out.WriteLine('first-output'); [Console]::Error.WriteLine('second-output')"
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($scriptText))
                foreach ($mode in '-S none', ('-oControlMaster=auto -oControlPersist=30 -S "{0}"' -f $controlPath),
                    ('-S "{0}"' -f $controlPath)) {
                    Invoke-MuxRedirect ('-n -vv {0} test_target powershell.exe -NoProfile -EncodedCommand {1}' -f $mode, $encoded)
                    $LASTEXITCODE | Should Be 0
                    $data = [IO.File]::ReadAllText($stdoutFile)
                    $data.StartsWith("existing-prefix`r`ndebug1:") | Should Be $true
                    $data.EndsWith('existing-tail') | Should Be $true
                    if ($mode -ne '-S none') { $data | Should Match 'master session id' }
                    $stdoutFile | Should Contain '^first-output\s*$'
                    $stdoutFile | Should Contain '^second-output\s*$'
                    $data | Should Match 'Exit status|Received exit status'
                }
            } finally { ssh -S $controlPath -O exit test_target 2>$null }
        }

        It "$tC.$tI - an unready control pipe cannot turn a check into a login" -skip:$skip {
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
            $starter = $null
            $connection = $null
            try {
                $listener.Start()
                $accept = $listener.AcceptTcpClientAsync()
                $starter = Start-MuxClient $sshExe -ArgumentList @('-F', 'NUL', '-n',
                    '-oControlMaster=auto', '-oControlPersist=10', '-S', ('"{0}"' -f $controlPath),
                    '-p', $listener.LocalEndpoint.Port, '127.0.0.1')
                # The startup child has reserved ControlPath and is waiting for the SSH banner.
                $accept.Wait(10000) | Should Be $true
                $connection = $accept.Result
                ssh -F NUL -vv -S $controlPath -oConnectTimeout=1 -O check -o 'ProxyCommand=cmd /c exit 1' 127.0.0.1 2>$stderrFile
                $LASTEXITCODE | Should Be 255
                $stderrFile | Should Contain 'master hello exchange failed'
                $stderrFile | Should Not Contain 'Executing proxy command'
            } finally {
                if ($connection) { $connection.Close() }
                $listener.Stop()
                if ($starter -and -not $starter.WaitForExit(5000)) { $starter.Kill() }
            }
        }

        It "$tC.$tI - independent passengers sharing an overlapped file retain every byte" -skip:$skip {
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                $scriptText = "[Console]::Out.Write('X' * 1048576)"
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($scriptText))
                $size = 4 * 1048576
                Invoke-MuxRedirect ('-qn -S "{0}" test_target powershell.exe -NoProfile -EncodedCommand {1}' -f $controlPath, $encoded) 4 $size
                $LASTEXITCODE | Should Be 0
                $expected = "existing-prefix`r`n" + ('X' * $size) + 'existing-tail'
                ([IO.File]::ReadAllText($stdoutFile) -ceq $expected) | Should Be $true
                # FILE_APPEND_DATA grants append, but no byte-range lock access.
                Invoke-MuxRedirect ('-qn -S "{0}" test_target echo append-ok' -f $controlPath) -Access 4 -Padding 0
                $LASTEXITCODE | Should Be 0
                ([IO.File]::ReadAllText($stdoutFile)).TrimEnd() | Should Be "existing-prefix`r`nexisting-tailappend-ok"
            } finally { Stop-MuxMaster }
        }

        It "$tC.$tI - control replies survive overlapped redirection and failed cancel reports failure" -skip:$skip {
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                $forward = "127.0.0.1:0:127.0.0.1:$port"
                foreach ($op in 'conninfo', 'check', 'forward') {
                    $argsText = '-oControlMaster=yes -S "{0}" -O {1}' -f $controlPath, $op
                    if ($op -eq 'forward') { $argsText += " -R $forward" }
                    Invoke-MuxRedirect "$argsText test_target"
                    $LASTEXITCODE | Should Be 0
                    $data = [IO.File]::ReadAllText($stdoutFile)
                    $data.StartsWith("existing-prefix`r`n") | Should Be $true
                    $data.EndsWith('existing-tail') | Should Be $true
                    switch ($op) {
                        'conninfo' { $stdoutFile | Should Contain 'Connection information for' }
                        'check'    { $stdoutFile | Should Contain '^Master running' }
                        'forward'  { $stdoutFile | Should Contain '^[1-9][0-9]*\s*$' }
                    }
                }
                ssh -S $controlPath -O cancel -R $forward test_target
                $LASTEXITCODE | Should Be 0
                ssh -S $controlPath -O cancel -R $forward test_target 2>$stderrFile
                $LASTEXITCODE | Should Be 255
                $stderrFile | Should Contain 'port not forwarded'
                # A read-only result descriptor must not produce a successful status.
                Invoke-MuxRedirect ('-S "{0}" -O conninfo test_target' -f $controlPath) -Access 2147483648
                $LASTEXITCODE | Should Be 255
            } finally { Stop-MuxMaster }
        }

        It "$tC.$tI - LocalCommand output reaches overlapped stdio before the session" -skip:$skip {
            try {
                foreach ($mode in '-S none', ('-oControlMaster=auto -oControlPersist=30 -S "{0}"' -f $controlPath)) {
                    Invoke-MuxRedirect ('-qn {0} -oPermitLocalCommand=yes -o "LocalCommand=echo LOCAL-OUT& echo LOCAL-ERR 1>&2" test_target echo REMOTE-OUT' -f $mode)
                    $LASTEXITCODE | Should Be 0
                    $data = [IO.File]::ReadAllText($stdoutFile)
                    $data | Should Match 'LOCAL-OUT\s+LOCAL-ERR\s+REMOTE-OUT'
                    $data.EndsWith('existing-tail') | Should Be $true
                }
            } finally { ssh -S $controlPath -O exit test_target 2>$null }
        }

        It "$tC.$tI - proxy diagnostics reach an overlapped stderr file" -skip:$skip {
            foreach ($mode in '-S none', ('-S "{0}" -oControlMaster=auto -oControlPersist=5' -f $controlPath)) {
                Invoke-MuxRedirect ('-F NUL -E "{0}" {1} -oBatchMode=yes -o "ProxyCommand=cmd.exe /d /c echo mux-overlapped-diagnostic 1>&2" 127.0.0.1' -f $logFile, $mode)
                $LASTEXITCODE | Should Be 255
                $data = [IO.File]::ReadAllText($stdoutFile)
                $data.StartsWith("existing-prefix`r`nmux-overlapped-diagnostic") | Should Be $true
                $data.EndsWith('existing-tail') | Should Be $true
                $stdoutFile | Should Contain '^mux-overlapped-diagnostic\s*$'
            }
        }

        It "$tC.$tI - a supplied stdio transport stays in the foreground client" -skip:$skip {
            $empty = Join-Path $testDir "empty-transport"
            [System.IO.File]::WriteAllBytes($empty, [byte[]]@())
            try {
                Start-MuxMaster -MasterLog $logFile | Should Be $true
                $opts = @("-v", "-oProxyCommand=-", "-oControlMaster=auto", "-oControlPersist=5", "-S", ('"{0}"' -f $controlPath), "test_target")
                $p = Start-MuxClient $sshExe -ArgumentList $opts -RedirectStandardInput $empty -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
                $p.WaitForExit(5000) | Should Be $true
                $p.ExitCode | Should Be 255
                $stdoutFile | Should Contain "^SSH-2.0-"
                $stderrFile | Should Not Contain "starting persistent mux master"
            } finally {
                if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force }
                Stop-MuxMaster
                Remove-Item -LiteralPath $empty -ErrorAction SilentlyContinue
            }
        }

        It "$tC.$tI - host-key refusal ends startup without a second attempt" -skip:$skip {
            $opts = @("-oControlMaster=auto", "-oControlPersist=5", "-oStrictHostKeyChecking=yes",
                "-oUserKnownHostsFile=NUL", "-oGlobalKnownHostsFile=NUL", "-oVerifyHostKeyDNS=no", "-oBatchMode=yes")
            ssh @opts -S $controlPath test_target echo unexpected 2>$stderrFile
            $LASTEXITCODE | Should Be 255
            @(Select-String -Path $stderrFile -Pattern 'Host key verification failed').Count | Should Be 1
        }

        It "$tC.$tI - remote forwarding refusal is visible before startup completes" -skip:$skip {
            $busy = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
            try {
                $busy.Server.ExclusiveAddressUse = $true
                $busy.Start()
                $forward = "127.0.0.1:$($busy.LocalEndpoint.Port):127.0.0.1:22"
                $opts = @("-oControlMaster=auto", "-oControlPersist=30", "-S", $controlPath, "-R", $forward)
                ssh @opts -oExitOnForwardFailure=yes test_target echo unexpected 2>$stderrFile
                $LASTEXITCODE | Should Be 255
                $stderrFile | Should Contain "remote port forwarding failed"
                ssh @opts -oExitOnForwardFailure=no test_target echo session-ok 2>$stderrFile | Set-Content $stdoutFile
                $LASTEXITCODE | Should Be 0
                $stderrFile | Should Contain "remote port forwarding failed"
                $stdoutFile | Should Contain "session-ok"
            } finally {
                $busy.Stop()
                ssh -S $controlPath -O exit test_target 2>$null
            }
        }

        It "$tC.$tI - persistent proxy releases captured stderr at passenger exit" -skip:$skip {
            $si = New-Object System.Diagnostics.ProcessStartInfo
            $si.FileName = $sshExe
            $si.Arguments = '-oControlMaster=auto -oControlPersist=30 -S "{0}" -o "ProxyCommand=cmd.exe /d /c echo mux-proxy-starting 1>&2 & ssh -S none -W [%h]:%p test_target" test_target echo proxy-ok' -f $controlPath
            $si.UseShellExecute = $false
            $si.CreateNoWindow = $true
            $si.RedirectStandardError = $true
            $si.RedirectStandardOutput = $true
            $p = [System.Diagnostics.Process]::Start($si)
            try {
                $stdout = $p.StandardOutput.ReadToEndAsync()
                $stderr = $p.StandardError.ReadToEndAsync()
                Wait-MuxClient $p
                $stdout.Wait(3000) | Should Be $true
                $stdout.Result.Trim() | Should Be "proxy-ok"
                $stderr.Wait(3000) | Should Be $true
                $stderr.Result | Should Match "mux-proxy-starting"
                ssh -S $controlPath -O check test_target 2>$null
                $LASTEXITCODE | Should Be 0
            } finally {
                ssh -S $controlPath -O exit test_target 2>$null
                $p.Dispose()
            }
        }

        It "$tC.$tI - stdio forwarding exits after the remote endpoint closes" -skip:$skip {
            $inputFile = Join-Path $testDir "mux-stdio-input"
            "mux-stdio-eof" | Set-Content $inputFile -Encoding ASCII
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
            $client = $null
            $p = $null
            try {
                $listener.Start()
                $accept = $listener.AcceptTcpClientAsync()
                $p = Start-MuxClient -FilePath $sshExe `
                    -ArgumentList @("-v", "-oControlMaster=auto", "-oControlPersist=30", `
                        "-S", "`"$controlPath`"", "-W", "127.0.0.1:$($listener.LocalEndpoint.Port)", "test_target") `
                    -RedirectStandardInput $inputFile `
                    -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
                $accept.Wait(10000) | Should Be $true
                $client = $accept.Result
                $stream = $client.GetStream()
                $stream.ReadTimeout = 10000
                $stream.WriteTimeout = 10000
                $buf = New-Object byte[] 1024
                while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                    $stream.Write($buf, 0, $n)
                }
                $client.Close()
                Wait-MuxClient $p 10000
                $stdoutFile | Should Contain "mux-stdio-eof"
                Assert-MuxSession $stderrFile
                ssh -S $controlPath -O check test_target 2>$null
                $LASTEXITCODE | Should Be 0
            } finally {
                if ($client) { $client.Close() }
                $listener.Stop()
                if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force }
                ssh -S $controlPath -O exit test_target 2>$null
                Remove-Item -LiteralPath $inputFile -ErrorAction SilentlyContinue
            }
        }
    }
}
