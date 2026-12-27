# PattN: Invoke-WebRequest for the packaging steps, which tries again and has the second way that github-download.sh
# gives curl and wget: a file that raw.githubusercontent.com refuses comes by git, from github.com itself.
#
# Dot-source this file. A call with -OutFile gets the second way; the other arguments go to the real Invoke-WebRequest,
# except its two for retries, which are set here.
function Invoke-WebRequest($Uri, $OutFile, $MaximumRetryCount, $RetryIntervalSec) {
    $call = @{ Uri = $Uri }
    if ($OutFile) {
        $call.OutFile = $OutFile
    }

    # <owner>/<repository>/<ref>/<path>, with a ref like master or refs/heads/master
    $server = '(?:raw\.githubusercontent\.com/([^/]+/[^/]+)|github\.com/([^/]+/[^/]+)/raw)'
    if ($OutFile -and "$Uri" -match "^https://$server/((?:refs/[^/]+/)?[^/]+)/(.+)`$") {
        $repository = "$($Matches[1])$($Matches[2])"
        $ref = $Matches[3]
        $path = $Matches[4]
        try {
            Microsoft.PowerShell.Utility\Invoke-WebRequest @call @args -MaximumRetryCount 2 -RetryIntervalSec 2
            return
        } catch {
            Write-Host "[!] $Uri`: $($_.Exception.Message)"
        }

        $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
        try {
            $env:GIT_TERMINAL_PROMPT = '0'
            git init -q $work
            git -C $work remote add origin "https://github.com/$repository"
            git -C $work fetch -q --depth 1 --no-tags --filter=blob:none origin $ref
            $file = git -C $work unpack-file "FETCH_HEAD:$path"
            if ($LASTEXITCODE -eq 0) {
                Move-Item -LiteralPath (Join-Path $work $file) -Destination $OutFile -Force -ErrorAction Stop
                Write-Host "[+] $Uri (by git)"
                return
            }
        } catch {
            Write-Host "[!] $Uri by git: $($_.Exception.Message)"
        } finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
            # A step of a workflow fails when it ends with another exit code
            $global:LASTEXITCODE = 0
        }
    }

    Microsoft.PowerShell.Utility\Invoke-WebRequest @call @args -MaximumRetryCount 30 -RetryIntervalSec 5
}
