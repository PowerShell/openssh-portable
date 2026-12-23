Describe 'SFTP server inherited standard handles' -Tags 'CI' {
    BeforeAll {
        if ($global:OpenSSHTestInfo -and $global:OpenSSHTestInfo['OpenSSHBinPath']) {
            $server = Join-Path $global:OpenSSHTestInfo['OpenSSHBinPath'] 'sftp-server.exe'
        } else {
            $server = (Get-Command sftp-server.exe -ErrorAction Stop).Source
        }

        function Read-SftpBytes($stream, $count) {
            $buffer = New-Object byte[] $count
            $offset = 0
            while ($offset -lt $count) {
                $read = $stream.ReadAsync($buffer, $offset, $count - $offset)
                if (-not $read.Wait(5000)) { throw 'Timed out waiting for SFTP response' }
                if ($read.Result -eq 0) { throw 'Unexpected EOF during SFTP response' }
                $offset += $read.Result
            }
            return ,$buffer
        }

        function Read-SftpReply($stream) {
            $prefix = Read-SftpBytes $stream 4
            $size = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($prefix, 0))
            if ($size -lt 5 -or $size -gt 262144) { throw "Invalid SFTP packet length $size" }
            Read-SftpBytes $stream $size
        }
    }

    It 'Responds before EOF on redirected pipes with <Case>' -TestCases @(
        @{ Case = 'matching synchronous state'; Types = 3,3,3 }
        @{ Case = 'stale overlapped stdin'; Types = 2,3,3 }
        @{ Case = 'stale overlapped stdout'; Types = 3,2,3 }
        @{ Case = 'stale overlapped stdio'; Types = 2,2,2 }
    ) {
        param($Case, $Types)
        $start = New-Object System.Diagnostics.ProcessStartInfo
        $start.FileName = $server
        $start.WorkingDirectory = $TestDrive
        $start.Arguments = '-R -e'
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $fdState = 'c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE'
        $start.EnvironmentVariables[$fdState] = [Convert]::ToBase64String(
            [byte[]](@(0,0,0,0) + $Types + 0))

        $encoding = [Console]::InputEncoding
        $hasUtf8Bom = $encoding.CodePage -eq 65001 -and $encoding.GetPreamble().Length -gt 0
        $child = $null
        try {
            if ($hasUtf8Bom) {
                [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
            }
            $child = [System.Diagnostics.Process]::Start($start)
            $stdin = $child.StandardInput.BaseStream
            $stdout = $child.StandardOutput.BaseStream
            [byte[]]$init = 0,0,0,5, 1, 0,0,0,3
            $stdin.Write($init, 0, $init.Length)
            $stdin.Flush()
            $version = Read-SftpReply $stdout
            ($version[0..4] -join ',') | Should Be '2,0,0,0,3'

            [byte[]]$statDot = 0,0,0,10, 17, 0,0,0,1, 0,0,0,1, 46
            $stdin.Write($statDot, 0, $statDot.Length)
            $stdin.Flush()
            $attributes = Read-SftpReply $stdout
            ($attributes[0..4] -join ',') | Should Be '105,0,0,0,1'
            $stdin.Close()
            $child.WaitForExit(5000) | Should Be $true
            $child.ExitCode | Should Be 0
        } finally {
            try {
                if ($child -and -not $child.HasExited) {
                    $child.Kill()
                    $null = $child.WaitForExit(5000)
                }
            } finally {
                if ($child) { $child.Dispose() }
                if ($hasUtf8Bom) { [Console]::InputEncoding = $encoding }
            }
        }
    }
}
