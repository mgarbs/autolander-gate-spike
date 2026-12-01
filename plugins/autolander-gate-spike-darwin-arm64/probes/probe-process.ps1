# Facts about one process, as one JSON line on stdout. Throwaway spike code (plan 08).
#
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File probe-process.ps1 -TargetPid <int> [-Inside]
#
# The parameter is not named Pid: PowerShell keeps $PID for its own process id.
#
# Output fields: pid, ppid, image, parentImage, ancestors ([{ pid, image }], nearest first),
# sessionId, packageFullName, inJob, jobPids, jobImages, jobLimitFlags, integrityLevel,
# isAppContainer, commandLine, mainWindowHandle, mainWindowTitle, bootAt, hostVersions, error.
#
# With -Inside the caller is the target itself (the service or the shim starts this script as its
# own child), and more facts are read from the caller's own job and token, which it shares with
# the target: jobPids, jobImages, jobLimitFlags (0x2000 kill on close, 0x800 breakaway allowed,
# 0x1000 silent breakaway), integrityLevel and isAppContainer. Without -Inside they are null,
# because they would describe the caller, not the target.
#
# The job facts need one more step. Node puts every child it starts into a job object of its own
# (limit flags 0x3C00), nested inside whatever job Node itself is in. Seen from a direct child,
# "my job" is therefore that small private job, not the job of the target. That private job lets
# grandchildren leave silently, so with -Inside this script first starts itself once more
# (-Relayed, internal) and prints what that grandchild reports: its job is the innermost job of
# the target that keeps its descendants. The job facts are reported only when that job's process
# list holds the target; otherwise they stay null (for example when the target's own job lets
# children leave silently), and inJob still says whether the target is in any job.
#
# `error` is null on success. It is set when a fact the gates judge could not be read (parent,
# package identity, job, session; with -Inside also the job list and whoami); every field that
# could not be read is null. A null packageFullName with a null error means "no package identity".
# hostVersions, bootAt, commandLine and the window fields are null when they cannot be read and
# never set `error`. The line is ASCII only, so the console code page cannot damage it.
#
# This file is ASCII only: Windows PowerShell 5.1 reads a script without a byte-order mark in the
# system code page.

param(
  [int]$TargetPid = 0,
  [switch]$Inside,
  [switch]$Relayed
)

$ErrorActionPreference = 'Stop'

function Write-ProbeLine($text) {
  try { [Console]::Out.WriteLine($text) } catch { Write-Output $text }
}

if ($Inside -and -not $Relayed) {
  $relayedLine = $null
  try {
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $relayedOutput = & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -TargetPid $TargetPid -Inside -Relayed
    foreach ($candidate in @($relayedOutput)) {
      if ($candidate -is [string] -and $candidate.Trim().StartsWith('{')) { $relayedLine = $candidate.Trim() }
    }
  } catch { }
  if ($null -ne $relayedLine) {
    Write-ProbeLine $relayedLine
    exit 0
  }
  # The second start did not answer: the facts are read from here, and the job facts stay null
  # unless this process happens to share the target's job.
}

$facts = [ordered]@{
  pid = $TargetPid
  ppid = $null
  image = $null
  parentImage = $null
  ancestors = $null
  sessionId = $null
  packageFullName = $null
  inJob = $null
  jobPids = $null
  jobImages = $null
  jobLimitFlags = $null
  integrityLevel = $null
  isAppContainer = $null
  commandLine = $null
  mainWindowHandle = $null
  mainWindowTitle = $null
  bootAt = $null
  hostVersions = $null
  error = $null
}
$failures = @()

# The text of an error in one line. For an exception thrown inside a .NET call it is the text of
# that exception, without the wrapper PowerShell puts around it.
function Get-Reason($record) {
  $text = [string]$record
  try {
    $inner = $record.Exception.InnerException
    if ($null -ne $inner) { $text = ([string]$inner -split "`n")[0] -replace '^[\w\.]+: ', '' }
  } catch { }
  return (($text -replace '\s+', ' ') -replace '^ | $', '')
}

$nativeSource = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace AutoLanderGateSpike
{
    public static class Probe
    {
        const uint QueryLimited = 0x1000;        // PROCESS_QUERY_LIMITED_INFORMATION
        const int NoPackage = 15700;             // APPMODEL_ERROR_NO_PACKAGE
        const int InsufficientBuffer = 122;      // ERROR_INSUFFICIENT_BUFFER
        const int MoreData = 234;                // ERROR_MORE_DATA

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern int GetPackageFullName(IntPtr process, ref uint length, StringBuilder fullName);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool QueryInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length, out uint returned);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr token, int infoClass, out uint value, uint length, out uint returned);

        static Exception Failed(string call)
        {
            return new InvalidOperationException(call + " failed with error " + Marshal.GetLastWin32Error());
        }

        static IntPtr Open(uint processId)
        {
            IntPtr handle = OpenProcess(QueryLimited, false, processId);
            if (handle == IntPtr.Zero) throw Failed("OpenProcess");
            return handle;
        }

        // The package full name of a process; null when it has no package identity.
        public static string PackageFullName(uint processId)
        {
            IntPtr handle = Open(processId);
            try
            {
                uint length = 0;
                int rc = GetPackageFullName(handle, ref length, null);
                if (rc == NoPackage) return null;
                if (rc != InsufficientBuffer) throw new InvalidOperationException("GetPackageFullName failed with error " + rc);
                StringBuilder name = new StringBuilder((int)length + 1);
                rc = GetPackageFullName(handle, ref length, name);
                if (rc == NoPackage) return null;
                if (rc != 0) throw new InvalidOperationException("GetPackageFullName failed with error " + rc);
                return name.ToString();
            }
            finally { CloseHandle(handle); }
        }

        // Whether a process is in any job object.
        public static bool InJob(uint processId)
        {
            IntPtr handle = Open(processId);
            try
            {
                bool result;
                if (!IsProcessInJob(handle, IntPtr.Zero, out result)) throw Failed("IsProcessInJob");
                return result;
            }
            finally { CloseHandle(handle); }
        }

        public static long SessionId(uint processId)
        {
            uint sessionId;
            if (!ProcessIdToSessionId(processId, out sessionId)) throw Failed("ProcessIdToSessionId");
            return sessionId;
        }

        static bool OwnProcessInJob()
        {
            bool result;
            if (!IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out result)) throw Failed("IsProcessInJob");
            return result;
        }

        // The process ids in the job of the calling process (JobObjectBasicProcessIdList);
        // null when the caller is in no job.
        public static long[] OwnJobPids()
        {
            if (!OwnProcessInJob()) return null;
            int capacity = 256;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                int size = 8 + IntPtr.Size * capacity;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint returned;
                    bool ok = QueryInformationJobObject(IntPtr.Zero, 3, buffer, (uint)size, out returned);
                    int error = Marshal.GetLastWin32Error();
                    if (!ok && error != MoreData) throw new InvalidOperationException("QueryInformationJobObject failed with error " + error);
                    if (ok)
                    {
                        int listed = Marshal.ReadInt32(buffer, 4);
                        long[] ids = new long[listed];
                        for (int i = 0; i < listed; i++) ids[i] = Marshal.ReadIntPtr(buffer, 8 + IntPtr.Size * i).ToInt64();
                        return ids;
                    }
                    capacity = Marshal.ReadInt32(buffer, 0) + 64;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            throw new InvalidOperationException("the job process list kept growing");
        }

        // LimitFlags of the job of the calling process (JobObjectExtendedLimitInformation);
        // -1 when the caller is in no job.
        public static long OwnJobLimitFlags()
        {
            if (!OwnProcessInJob()) return -1;
            int size = IntPtr.Size == 8 ? 144 : 112;          // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint returned;
                if (!QueryInformationJobObject(IntPtr.Zero, 9, buffer, (uint)size, out returned)) throw Failed("QueryInformationJobObject");
                return (uint)Marshal.ReadInt32(buffer, 16);   // BasicLimitInformation.LimitFlags
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        // TokenIsAppContainer of the calling process.
        public static bool OwnTokenIsAppContainer()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out token)) throw Failed("OpenProcessToken");
            try
            {
                uint value;
                uint returned;
                if (!GetTokenInformation(token, 29, out value, 4, out returned)) throw Failed("GetTokenInformation");
                return value != 0;
            }
            finally { CloseHandle(token); }
        }
    }
}
'@

try {
  if ($TargetPid -le 0) { throw 'usage: probe-process.ps1 -TargetPid <int> [-Inside]' }

  # Parent chain, image and command line, from one listing of all processes.
  $procs = $null
  try {
    $table = @{}
    foreach ($p in (Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine, CreationDate -OperationTimeoutSec 8)) {
      $table[[int]$p.ProcessId] = $p
    }
    $procs = $table
    $self = $procs[$TargetPid]
    if ($null -eq $self) { throw "process $TargetPid not found" }
    $facts.image = [string]$self.Name
    $facts.ppid = [int]$self.ParentProcessId
    if ($null -ne $self.CommandLine) { $facts.commandLine = [string]$self.CommandLine }
    $chain = @()
    $seen = @{}
    $seen[$TargetPid] = $true
    $child = $self
    while ($chain.Count -lt 32) {
      $parentId = [int]$child.ParentProcessId
      if ($parentId -le 0 -or $seen.ContainsKey($parentId)) { break }
      $parent = $procs[$parentId]
      if ($null -eq $parent) { break }
      # A "parent" created after its child is another process that was given the id of the real,
      # ended parent: the chain stops there.
      if ($null -ne $parent.CreationDate -and $null -ne $child.CreationDate -and $parent.CreationDate -gt $child.CreationDate) { break }
      $chain += [ordered]@{ pid = $parentId; image = [string]$parent.Name }
      $seen[$parentId] = $true
      $child = $parent
    }
    $facts.ancestors = $chain
    if ($chain.Count -gt 0) { $facts.parentImage = $chain[0].image }
  } catch { $failures += 'parent: ' + (Get-Reason $_) }

  # Package identity, job membership and session, through Win32.
  $native = $false
  try {
    Add-Type -TypeDefinition $nativeSource
    $native = $true
  } catch { $failures += 'native: ' + (Get-Reason $_) }
  if ($native) {
    try { $facts.packageFullName = [AutoLanderGateSpike.Probe]::PackageFullName($TargetPid) } catch { $failures += 'package: ' + (Get-Reason $_) }
    try { $facts.inJob = [bool][AutoLanderGateSpike.Probe]::InJob($TargetPid) } catch { $failures += 'job: ' + (Get-Reason $_) }
    try { $facts.sessionId = [int64][AutoLanderGateSpike.Probe]::SessionId($TargetPid) } catch { $failures += 'session: ' + (Get-Reason $_) }
  }

  if ($Inside) {
    if ($native) {
      try {
        $ids = [AutoLanderGateSpike.Probe]::OwnJobPids()
        if ($null -ne $ids) {
          $list = @()
          foreach ($id in $ids) { $list += [int64]$id }
          # A list without the target describes some other job (Node's private job for its
          # children, or none of the target's jobs keeps its descendants): the values stay null.
          if ($list -contains [int64]$TargetPid) {
            $images = @()
            foreach ($id in $list) {
              $name = $null
              if ($null -ne $procs -and $procs.ContainsKey([int]$id)) { $name = [string]$procs[[int]$id].Name }
              $images += $name
            }
            $flags = [int64][AutoLanderGateSpike.Probe]::OwnJobLimitFlags()
            $facts.jobPids = $list
            $facts.jobImages = $images
            if ($flags -ge 0) { $facts.jobLimitFlags = $flags }
          }
        }
      } catch { $failures += 'job list: ' + (Get-Reason $_) }
    }

    $groups = $null
    try {
      $whoami = Join-Path $env:SystemRoot 'System32\whoami.exe'
      $lines = & $whoami /groups /fo csv
      if ($LASTEXITCODE -ne 0) { throw "whoami.exe exited with code $LASTEXITCODE" }
      $groups = ($lines -join "`n")
    } catch { $failures += 'whoami: ' + (Get-Reason $_) }
    if ($null -ne $groups) {
      if ($groups -match 'S-1-16-(\d+)') {
        $rid = [int]$Matches[1]
        $levels = @{ 0 = 'untrusted'; 4096 = 'low'; 8192 = 'medium'; 8448 = 'medium-plus'; 12288 = 'high'; 16384 = 'system'; 20480 = 'protected' }
        if ($levels.ContainsKey($rid)) { $facts.integrityLevel = $levels[$rid] } else { $facts.integrityLevel = 'S-1-16-' + $rid }
      }
      $facts.isAppContainer = [bool]($groups -match 'S-1-15-2-\d')
    }
    # The token itself says whether it is an AppContainer token; the group list may not show it.
    if ($native) {
      try {
        if ([AutoLanderGateSpike.Probe]::OwnTokenIsAppContainer()) { $facts.isAppContainer = $true }
        elseif ($null -eq $facts.isAppContainer) { $facts.isAppContainer = $false }
      } catch { }
    }
  }

  try {
    $window = Get-Process -Id $TargetPid
    $facts.mainWindowHandle = [int64]$window.MainWindowHandle
    $facts.mainWindowTitle = [string]$window.MainWindowTitle
  } catch { }

  try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 8
    $facts.bootAt = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
  } catch { }

  # Versions of the chat apps: the installed package, or for Claude without a package the newest
  # legacy install. A value is null when that app is not installed; the whole field is null when
  # the packages could not be listed.
  try {
    $versions = [ordered]@{ claude = $null; chatgpt = $null }
    foreach ($package in @(Get-AppxPackage)) {
      $name = [string]$package.Name
      if ($null -eq $versions.claude -and $name -match 'Claude') { $versions.claude = [string]$package.Version }
      if ($null -eq $versions.chatgpt -and $name -match 'OpenAI|ChatGPT|Codex') { $versions.chatgpt = [string]$package.Version }
    }
    if ($null -eq $versions.claude -and $env:LOCALAPPDATA) {
      try {
        $legacy = Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'AnthropicClaude\app-*\claude.exe') -ErrorAction SilentlyContinue |
          Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($null -ne $legacy) { $versions.claude = [string]$legacy.VersionInfo.ProductVersion }
      } catch { }
    }
    $facts.hostVersions = $versions
  } catch { }
} catch { $failures += 'probe: ' + (Get-Reason $_) }

$line = $null
try {
  if ($failures.Count -gt 0) { $facts.error = ($failures -join '; ') }
  $line = ConvertTo-Json -InputObject $facts -Compress -Depth 6
  try {
    $line = [regex]::Replace($line, '[^\x20-\x7e]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
  } catch {
    $line = $line -replace '[^\x20-\x7e]', '?'
  }
} catch {
  $reason = ('probe output: ' + (Get-Reason $_)) -replace '[^\x20-\x7e]', '?' -replace '\\', '/' -replace '"', "'"
  $line = '{"pid":' + $TargetPid + ',"ppid":null,"image":null,"parentImage":null,"ancestors":null,"sessionId":null,' +
    '"packageFullName":null,"inJob":null,"jobPids":null,"jobImages":null,"jobLimitFlags":null,"integrityLevel":null,' +
    '"isAppContainer":null,"commandLine":null,"mainWindowHandle":null,"mainWindowTitle":null,"bootAt":null,' +
    '"hostVersions":null,"error":"' + $reason + '"}'
}
Write-ProbeLine $line
exit 0
