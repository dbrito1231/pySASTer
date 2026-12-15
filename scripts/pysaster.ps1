# pysaster host wrapper (Windows PowerShell 5.1, PowerShell 7 on Windows/Linux/macOS).
#   pysaster.ps1 build
#   pysaster.ps1 scan <path> [--out DIR] [pysaster scan options...]

$Image = 'pysaster:latest'

function Show-Usage {
    @'
Usage:
  pysaster.ps1 build
      Build the pysaster:latest image (linux/amd64).
  pysaster.ps1 scan <path> [--out DIR] [pysaster scan options]
      Scan a folder or a single .py file. Reports go to DIR (default ./pysaster-reports).
      Options such as --tools, --fail-on, --config, --bandit-args "..." are passed through.

Environment:
  PYSASTER_RUNTIME=docker|podman   container runtime (default: podman if installed, else docker)

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage error or tool failure.
'@
}

function Fail([string]$Message) {
    [Console]::Error.WriteLine("pysaster: error: $Message")
    exit 2
}

function Get-Runtime {
    $requested = $env:PYSASTER_RUNTIME
    if ($requested) {
        if ($requested -ne 'docker' -and $requested -ne 'podman') {
            Fail "PYSASTER_RUNTIME must be 'docker' or 'podman' (got '$requested')"
        }
        if (-not (Get-Command $requested -ErrorAction SilentlyContinue)) {
            Fail "$requested was requested by PYSASTER_RUNTIME but is not installed or not on PATH"
        }
        return $requested
    }
    if (Get-Command podman -ErrorAction SilentlyContinue) { return 'podman' }
    if (Get-Command docker -ErrorAction SilentlyContinue) { return 'docker' }
    Fail 'neither podman nor docker found on PATH'
}

function Resolve-HostPath([string]$Path) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

# $IsLinux / $IsMacOS exist only in PowerShell 6+; in Windows PowerShell 5.1 they are absent (-> false).
$onLinux = [bool](Get-Variable IsLinux -ValueOnly -ErrorAction SilentlyContinue)

$command = if ($args.Count -gt 0) { [string]$args[0] } else { '' }
$rest = @()
if ($args.Count -gt 1) { $rest = @($args[1..($args.Count - 1)] | ForEach-Object { [string]$_ }) }

switch ($command) {
    '' { [Console]::Error.WriteLine((Show-Usage | Out-String).TrimEnd()); exit 2 }
    { $_ -in '-h', '--help', 'help' } { Show-Usage; exit 0 }
    'build' {
        if ($rest.Count -gt 0) { Fail 'build takes no arguments' }
        $runtime = Get-Runtime
        $repoRoot = Split-Path -Parent $PSScriptRoot
        & $runtime build --platform linux/amd64 -t $Image $repoRoot
        exit $LASTEXITCODE
    }
    'scan' {
        if ($rest.Count -lt 1) { Fail 'scan needs a path (see --help)' }
        $path = $rest[0]
        $out = './pysaster-reports'
        $pass = @()
        $i = 1
        while ($i -lt $rest.Count) {
            $a = $rest[$i]
            if ($a -eq '--out') {
                if ($i + 1 -ge $rest.Count) { Fail '--out needs a folder' }
                $out = $rest[$i + 1]
                $i += 2
            } elseif ($a.StartsWith('--out=')) {
                $out = $a.Substring(6)
                $i += 1
            } else {
                $pass += $a
                $i += 1
            }
        }
        if (-not $out) { Fail '--out needs a folder' }

        $full = Resolve-HostPath $path
        if (Test-Path -LiteralPath $full -PathType Container) {
            $src = $full
            $target = '/src'
        } elseif (Test-Path -LiteralPath $full -PathType Leaf) {
            $src = Split-Path -Parent $full
            $target = '/src/' + (Split-Path -Leaf $full)
        } else {
            Fail "path not found: $path"
        }

        $runtime = Get-Runtime  # before creating the report folder, so a missing runtime leaves nothing behind
        $outFull = Resolve-HostPath $out
        if (-not (Test-Path -LiteralPath $outFull -PathType Container)) {
            try { New-Item -ItemType Directory -Path $outFull -Force -ErrorAction Stop | Out-Null }
            catch { Fail "cannot create report folder: $out" }
        }

        $extra = @()
        if ($onLinux) {
            if ($runtime -eq 'podman') { $extra += '--userns=keep-id' }
            else { $extra += '--user'; $extra += ((& id -u) + ':' + (& id -g)) }
            $extra += '--security-opt'; $extra += 'label=disable'
        }

        $runArgs = @('run', '--rm', '--platform', 'linux/amd64') + $extra +
            @('-v', "${src}:/src:ro", '-v', "${outFull}:/out", $Image, 'scan', $target) + $pass
        & $runtime @runArgs
        exit $LASTEXITCODE
    }
    default {
        [Console]::Error.WriteLine("pysaster: error: unknown command '$command'")
        [Console]::Error.WriteLine((Show-Usage | Out-String).TrimEnd())
        exit 2
    }
}
