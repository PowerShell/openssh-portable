# Run in a separate Windows PowerShell process so Pester keeps its own stdio.
# FileStream redirection through a PowerShell pipeline would create a pipe.
param([string]$Executable, [string]$OutputFile, [string]$ArgumentsFile, [long]$Offset,
    [int]$Copies = 1, [uint32]$Access = 0x40000000, [switch]$SharedPipe)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class MuxRedirect {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern SafeFileHandle CreateFile(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetHandleInformation(SafeFileHandle file, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetStdHandle(int stream, SafeHandle file);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetFilePointerEx(SafeFileHandle file, long offset,
        out long position, uint origin);
}
'@
try {
    if ($SharedPipe) {
        $reader = New-Object IO.Pipes.AnonymousPipeServerStream([IO.Pipes.PipeDirection]::In, [IO.HandleInheritability]::Inheritable)
        $file = $reader.ClientSafePipeHandle
        $capture = [IO.File]::Create($OutputFile)
        $drain = $reader.CopyToAsync($capture)
    } else {
        $file = [MuxRedirect]::CreateFile($OutputFile, $Access, 3, [IntPtr]::Zero, 3,
            0x40000000, [IntPtr]::Zero) # OPEN_EXISTING, FILE_FLAG_OVERLAPPED
        [long]$position = 0
        if ($file.IsInvalid -or -not [MuxRedirect]::SetHandleInformation($file, 1, 1) -or
            -not [MuxRedirect]::SetFilePointerEx($file, $Offset, [ref]$position, 0)) {
            throw (New-Object ComponentModel.Win32Exception)
        }
    }
    if (-not [MuxRedirect]::SetStdHandle(-11, $file) -or
        -not [MuxRedirect]::SetStdHandle(-12, $file)) {
        throw (New-Object ComponentModel.Win32Exception)
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.Arguments = [IO.File]::ReadAllText($ArgumentsFile)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $processes = @()
    try {
        for ($i = 0; $i -lt $Copies; $i++) {
            $process = [Diagnostics.Process]::Start($info)
            $processes += $process
            $process.StandardInput.Close()
        }
        if ($SharedPipe) { $reader.DisposeLocalCopyOfClientHandle() }
        foreach ($process in $processes) {
            if (-not $process.WaitForExit(30000)) {
                throw 'Timed out waiting for SSH with redirected stdio'
            }
            if ($process.ExitCode -ne 0) { exit $process.ExitCode }
        }
        if ($SharedPipe -and -not $drain.Wait(5000)) { throw 'Output pipe did not close' }
        exit 0
    } finally {
        foreach ($process in $processes) {
            if (-not $process.HasExited) { $process.Kill() }
            $process.Dispose()
        }
    }
} finally {
    if ($file) { $file.Dispose() }
    if ($reader) { $reader.Dispose() }
    if ($capture) { $capture.Dispose() }
}
