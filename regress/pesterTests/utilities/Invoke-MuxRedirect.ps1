# Run in a separate Windows PowerShell process so Pester keeps its own stdio.
# FileStream redirection through a PowerShell pipeline would create a pipe.
param([string]$Executable, [string]$OutputFile, [string]$ArgumentsFile, [long]$Offset)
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
    public static extern bool SetStdHandle(int stream, SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetFilePointerEx(SafeFileHandle file, long offset,
        out long position, uint origin);
}
'@
$file = [MuxRedirect]::CreateFile($OutputFile, 0x40000000, 3, [IntPtr]::Zero, 3,
    0x40000000, [IntPtr]::Zero) # GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_OVERLAPPED
try {
    [long]$position = 0
    if ($file.IsInvalid -or -not [MuxRedirect]::SetHandleInformation($file, 1, 1) -or
        -not [MuxRedirect]::SetFilePointerEx($file, $Offset, [ref]$position, 0) -or
        -not [MuxRedirect]::SetStdHandle(-11, $file) -or
        -not [MuxRedirect]::SetStdHandle(-12, $file)) {
        throw (New-Object ComponentModel.Win32Exception)
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.Arguments = [IO.File]::ReadAllText($ArgumentsFile)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            throw 'Timed out waiting for SSH with redirected stdio'
        }
        exit $process.ExitCode
    } finally { $process.Dispose() }
} finally { $file.Dispose() }
