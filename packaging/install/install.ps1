# Kytheos CLI installer for Windows (PowerShell 5.1 or newer).
#
#   irm https://kytheos.com/install.ps1 | iex
#
# To choose a version, set it first (the one-line form cannot take arguments):
#   $env:KYTHEOS_VERSION = 'v0.1.0'; irm https://kytheos.com/install.ps1 | iex
#
# What it does: finds your processor type, downloads the matching zip from GitHub Releases,
# checks its SHA-256 against the published checksums file, optionally verifies the Sigstore
# signature (cosign) or the GitHub attestation (gh) when those tools are installed, and puts
# kytheos.exe in %LOCALAPPDATA%\Kytheos\bin. It does not need administrator rights and does not
# change your PATH unless you set KYTHEOS_ADD_TO_PATH=1.
#
# Settings (environment variables, all optional):
#   KYTHEOS_INSTALL_DIR     where to install (default: %LOCALAPPDATA%\Kytheos\bin)
#   KYTHEOS_VERSION         release tag such as v0.1.0 (default: latest release)
#   KYTHEOS_REPO            GitHub owner/name that hosts releases (default: kytheos/kytheos)
#   KYTHEOS_DOWNLOAD_BASE   full URL of a directory holding the release files, for mirrors and tests
#   KYTHEOS_REQUIRE_VERIFY  set to 1 to refuse to install unless the signature or attestation
#                           could be verified (needs cosign or gh)
#   KYTHEOS_ADD_TO_PATH     set to 1 to add the install directory to your user PATH

function Install-Kytheos {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    function Fail([string]$Message) {
        throw "Error: $Message"
    }

    $repo = if ($env:KYTHEOS_REPO) { $env:KYTHEOS_REPO } else { 'kytheos/kytheos' }
    $version = $env:KYTHEOS_VERSION
    $base = $env:KYTHEOS_DOWNLOAD_BASE
    $requireVerify = ($env:KYTHEOS_REQUIRE_VERIFY -eq '1')
    $package = 'kytheos-cli'

    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    $installDir = if ($env:KYTHEOS_INSTALL_DIR) { $env:KYTHEOS_INSTALL_DIR } else { Join-Path $localAppData 'Kytheos\bin' }

    # Older Windows PowerShell does not use TLS 1.2 by default.
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    # ---- platform ----
    $arch = $null
    try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { }
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE } }
    switch -Regex ($arch) {
        '^(X64|AMD64)$' { $target = 'x86_64-pc-windows-msvc' }
        '^ARM64$' { $target = 'aarch64-pc-windows-msvc' }
        default { Fail "Unsupported processor: $arch. Kytheos supports 64-bit Intel/AMD and ARM64 Windows." }
    }
    $archive = "$package-$target.zip"
    $checksums = "$archive.sha256"

    if (-not $base) {
        if ($version) {
            if (-not $version.StartsWith('v')) { $version = "v$version" }
            $base = "https://github.com/$repo/releases/download/$version"
        } else {
            $base = "https://github.com/$repo/releases/latest/download"
        }
    } elseif (-not $base.StartsWith('https://')) {
        Write-Host 'Note: using a custom download location that is not https.'
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("kytheos-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "Installing the Kytheos CLI for $target"
        Write-Host "Downloading $archive"
        $archivePath = Join-Path $tmp $archive
        $sumsPath = Join-Path $tmp $checksums
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $archivePath }
        catch { Fail "Could not download $base/$archive. Check the version and your connection." }
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$checksums" -OutFile $sumsPath }
        catch { Fail "Could not download the checksum file $base/$checksums." }

        # Checksum: one "<hash> *<name>" line (dist writes one file per archive).
        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sumsPath) {
            $parts = $line.Trim() -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $archive) { $expected = $parts[0]; break }
        }
        if (-not $expected) { Fail "The checksum file has no entry for $archive. Nothing was installed." }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
        if ($expected.ToLowerInvariant() -ne $actual) {
            Fail "Checksum mismatch for $archive (expected $expected, got $actual). The download may be corrupted or tampered with. Nothing was installed."
        }
        Write-Host "Checksum OK (SHA-256 $actual)"

        # Signature or attestation, when a verifier is installed. The checksum only proves the
        # file matches the list published beside it; these prove the release workflow built it.
        $verified = $false
        $identity = "^https://github\.com/$([regex]::Escape($repo))/\.github/workflows/release\.yml@refs/tags/v.*$"
        $issuer = 'https://token.actions.githubusercontent.com'
        if (Get-Command cosign -ErrorAction SilentlyContinue) {
            $bundle = Join-Path $tmp "$archive.sigstore.json"
            $haveBundle = $true
            try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive.sigstore.json" -OutFile $bundle } catch { $haveBundle = $false }
            if ($haveBundle) {
                & cosign verify-blob --bundle $bundle --certificate-identity-regexp $identity --certificate-oidc-issuer $issuer $archivePath *> $null
                if ($LASTEXITCODE -ne 0) { Fail 'The cosign signature did not verify. Nothing was installed.' }
                Write-Host 'Signature OK (cosign, signed by the Kytheos release workflow)'
                $verified = $true
            } else {
                Write-Host 'Note: no cosign signature was published for this download, so it was not verified.'
            }
        }
        if (-not $verified -and (Get-Command gh -ErrorAction SilentlyContinue)) {
            & gh auth status *> $null
            if ($LASTEXITCODE -eq 0) {
                & gh attestation verify $archivePath --repo $repo *> $null
                if ($LASTEXITCODE -ne 0) { Fail 'The GitHub attestation did not verify. Nothing was installed.' }
                Write-Host 'Attestation OK (GitHub build provenance)'
                $verified = $true
            } else {
                Write-Host 'Note: gh is installed but not signed in, so the build attestation was not checked.'
            }
        }
        if (-not $verified) {
            if ($requireVerify) { Fail 'KYTHEOS_REQUIRE_VERIFY is set and the signature could not be verified. Install cosign or gh and try again.' }
            Write-Host 'Signature not checked (install cosign or gh to verify who built it).'
        }

        # Unpack and install.
        $extract = Join-Path $tmp 'x'
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extract -Force
        $exe = Get-ChildItem -LiteralPath $extract -Recurse -Filter 'kytheos.exe' | Select-Object -First 1
        if (-not $exe) { Fail 'The archive does not contain kytheos.exe.' }

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        $dest = Join-Path $installDir 'kytheos.exe'
        $staged = Join-Path $installDir 'kytheos.exe.new'
        try {
            Copy-Item -LiteralPath $exe.FullName -Destination $staged -Force
            Move-Item -LiteralPath $staged -Destination $dest -Force
        } catch {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            Fail "Could not write $dest. If kytheos is running, close it and try again."
        }

        Write-Host ''
        Write-Host "Installed $dest"
        try { & $dest --version } catch { }

        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $onPath = $false
        if ($userPath) { $onPath = (($userPath -split ';') -contains $installDir) }
        if (-not $onPath) {
            if ($env:KYTHEOS_ADD_TO_PATH -eq '1') {
                $newPath = if ($userPath) { "$userPath;$installDir" } else { $installDir }
                [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
                Write-Host "Added $installDir to your user PATH. Open a new terminal to use it."
            } else {
                Write-Host ''
                Write-Host "$installDir is not on your PATH yet. To add it for your user, run:"
                Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';$installDir', 'User')"
            }
        }
        Write-Host ''
        Write-Host 'Try: kytheos prompt-check --help'
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-Kytheos
