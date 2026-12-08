param([Parameter(Mandatory=$true)][int]$TargetPid,[Parameter(Mandatory=$true)][string]$ExpectedExe)
$ErrorActionPreference='Stop'
# Inspect the installed process tree only. Reports retain image names and sandbox integrity levels.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VaultProcessToken {
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int info,IntPtr buffer,int size,out int count);
 [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
 [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid,uint idx);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 public static int Integrity(IntPtr process) {
  IntPtr token;if(!OpenProcessToken(process,8,out token))throw new System.ComponentModel.Win32Exception();
  IntPtr mem=IntPtr.Zero;
  try {int n=0;GetTokenInformation(token,25,IntPtr.Zero,0,out n);
   if(n<1||n>65536)throw new InvalidOperationException("Bad token length");
   mem=Marshal.AllocHGlobal(n);
   if(!GetTokenInformation(token,25,mem,n,out n))throw new System.ComponentModel.Win32Exception();
   IntPtr sid=Marshal.ReadIntPtr(mem);int count=Marshal.ReadByte(GetSidSubAuthorityCount(sid));
   return Marshal.ReadInt32(GetSidSubAuthority(sid,(uint)(count-1)));
  } finally {if(mem!=IntPtr.Zero)Marshal.FreeHGlobal(mem);CloseHandle(token);}
 }
}
'@
$exe=[IO.Path]::GetFullPath($ExpectedExe)
for($attempt=0;$attempt -lt 90;$attempt++){
 $all=@(Get-CimInstance Win32_Process)
 $seen=@{};$seen[$TargetPid]=$true
 do{
  $old=$seen.Count
  foreach($p in $all){if($seen.ContainsKey([int]$p.ParentProcessId)){$seen[[int]$p.ProcessId]=$true}}
 }while($old -ne $seen.Count)
 $own=@($all|Where-Object {$seen.ContainsKey([int]$_.ProcessId)})
 $render=@($own|Where-Object {$_.CommandLine -match '(?:^|\s)--type=renderer(?:\s|$)'})
 $hostProc=@($own|Where-Object {$_.Name -ieq 'aevotum-vault-windows-service.exe'})
 if($render.Count -gt 0 -and $hostProc.Count -gt 0){break}; Start-Sleep -Milliseconds 250
}
if(!$render -or !$hostProc){throw 'Bundled Chromium renderer or native signing service did not start'}
if(($own|Where-Object {$_.Name -match '(?i)msedge|webview2'})){throw 'Unexpected Edge process in the installed application tree'}
$levels=@()
foreach($r in $render){
 if(![string]::Equals($r.ExecutablePath,$exe,[StringComparison]::OrdinalIgnoreCase) -or $r.CommandLine -match '(?:^|\s)--no-sandbox(?:\s|$)'){throw 'Unexpected Chromium renderer image or sandbox flags'}
 $proc=Get-Process -Id $r.ProcessId
 $level=[VaultProcessToken]::Integrity($proc.Handle)
 if($level -gt 4096){throw "Chromium renderer is above low integrity: $level"}
 $levels+= $level
}
$serviceExe=[IO.Path]::Combine([IO.Path]::GetDirectoryName($exe),'resources','native','aevotum-vault-windows-service.exe')
if($hostProc.Count -ne 1 -or ![string]::Equals($hostProc[0].ExecutablePath,$serviceExe,[StringComparison]::OrdinalIgnoreCase)){throw 'Native service is outside the installed payload'}
$browser=Get-Process -Id $TargetPid
if(![string]::Equals($browser.MainModule.FileName,$exe,[StringComparison]::OrdinalIgnoreCase)){throw 'Installed Chromium image path mismatch'}
$modules=@($browser.Modules | ForEach-Object {$_.ModuleName})
if(($modules|Where-Object {$_ -match '(?i)msedge|webview2'})){throw 'Unexpected Edge browser module'}
$stream=[System.IO.File]::OpenRead($exe)
$algorithm=[System.Security.Cryptography.SHA256]::Create()
try { $imageHash=([System.BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
finally { $algorithm.Dispose(); $stream.Dispose() }
@{engine='Chromium';renderers=$render.Count;renderer_integrity=$levels;processes=@($own.Name|Sort-Object -Unique);
  runtime_module=$browser.MainModule.ModuleName;browser_sha256=$imageHash;edge_processes=0;edge_modules=0;service_in_installed_payload=$true}|ConvertTo-Json -Compress
