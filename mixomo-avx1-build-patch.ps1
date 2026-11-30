[CmdletBinding()]
param(
    [string]$RepositoryRoot = $PSScriptRoot,
    [string]$VcpkgTag = '2026.10.16',
    [ValidateSet('x64-windows')][string]$Triplet = 'x64-windows'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Assert-Path([string]$Path, [string]$Description) {
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Required $Description was not found: $Path"
    }
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $encoding = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}



# Evaluate the subset of C/C++ preprocessor expressions needed to determine
# which SIMD branches are active for the intended MSVC /arch:AVX target.
# Unknown symbols/expressions are treated as active (conservative): that can
# produce a warning, but cannot silently hide an unsupported instruction.
function Get-Avx1MacroState([string]$Name) {
    switch -Regex ($Name) {
        '^__AVX__$' { return $true }
        '^(?:__AVX2__|__AVX512[A-Z0-9_]*__|_M_AVX2|_M_AVX512[A-Z0-9_]*|__FMA__|_M_FMA|_M_ARM64)$' { return $false }
        '^(?:_M_X64|_WIN32|_WIN64|WIN32|WIN64|_MSC_VER|NDEBUG|UNICODE|_UNICODE)$' { return $true }
        default { return $null }
    }
}

function Get-Avx1OperatorPrecedence([string]$Operator) {
    switch ($Operator) {
        '!'  { return 3 }
        '&&' { return 2 }
        '||' { return 1 }
        default { return 0 }
    }
}

function Test-Avx1PreprocessorCondition([string]$Expression) {
    $expr = [regex]::Replace($Expression, '//.*$', '').Trim()
    $expr = [regex]::Replace($expr, '/\*.*?\*/', ' ')

    $definedPattern = 'defined\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|\bdefined\s+([A-Za-z_][A-Za-z0-9_]*)'
    $expr = [regex]::Replace($expr, $definedPattern, {
        param($match)
        $macroName = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[2].Value }
        $state = Get-Avx1MacroState $macroName
        if ($null -eq $state) { return '1' } # Unknown: scan conservatively.
        if ($state) { return '1' } else { return '0' }
    })

    # Replace bare architecture macros as well (e.g. #if __AVX2__).
    $expr = [regex]::Replace($expr, '\b[A-Za-z_][A-Za-z0-9_]*\b', {
        param($match)
        $state = Get-Avx1MacroState $match.Value
        if ($null -eq $state) { return '1' } # Unknown: scan conservatively.
        if ($state) { return '1' } else { return '0' }
    })

    $normalized = [regex]::Replace($expr, '\s+', '')
    $tokenMatches = [regex]::Matches($expr, '&&|\|\||!|\(|\)|0|1')
    $joinedTokens = @($tokenMatches | ForEach-Object { $_.Value }) -join ''
    if ($joinedTokens -ne $normalized -or $tokenMatches.Count -eq 0) {
        return $true # Unsupported expression: do not suppress a possible hit.
    }

    # Shunting-yard conversion to RPN, with ! > && > || precedence.
    $output = New-Object System.Collections.Generic.List[string]
    $operators = New-Object System.Collections.Generic.List[string]
    foreach ($tokenMatch in $tokenMatches) {
        $token = $tokenMatch.Value
        if ($token -eq '0' -or $token -eq '1') {
            $output.Add($token)
        }
        elseif ($token -eq '(') {
            $operators.Add($token)
        }
        elseif ($token -eq ')') {
            while ($operators.Count -gt 0 -and $operators[$operators.Count - 1] -ne '(') {
                $output.Add($operators[$operators.Count - 1])
                $operators.RemoveAt($operators.Count - 1)
            }
            if ($operators.Count -eq 0) { return $true }
            $operators.RemoveAt($operators.Count - 1)
            if ($operators.Count -gt 0 -and $operators[$operators.Count - 1] -eq '!') {
                $output.Add('!')
                $operators.RemoveAt($operators.Count - 1)
            }
        }
        elseif ($token -eq '!') {
            $operators.Add($token)
        }
        else {
            $precedence = Get-Avx1OperatorPrecedence $token
            while ($operators.Count -gt 0) {
                $top = $operators[$operators.Count - 1]
                if ($top -eq '(' -or (Get-Avx1OperatorPrecedence $top) -lt $precedence) { break }
                $output.Add($top)
                $operators.RemoveAt($operators.Count - 1)
            }
            $operators.Add($token)
        }
    }
    while ($operators.Count -gt 0) {
        $top = $operators[$operators.Count - 1]
        if ($top -eq '(') { return $true }
        $output.Add($top)
        $operators.RemoveAt($operators.Count - 1)
    }

    $values = New-Object System.Collections.Generic.List[bool]
    foreach ($token in $output) {
        if ($token -eq '0' -or $token -eq '1') {
            $values.Add($token -eq '1')
        }
        elseif ($token -eq '!') {
            if ($values.Count -lt 1) { return $true }
            $last = $values[$values.Count - 1]
            $values[$values.Count - 1] = -not $last
        }
        else {
            if ($values.Count -lt 2) { return $true }
            $right = $values[$values.Count - 1]
            $values.RemoveAt($values.Count - 1)
            $left = $values[$values.Count - 1]
            $values.RemoveAt($values.Count - 1)
            if ($token -eq '&&') { $values.Add(($left -and $right)) }
            else { $values.Add(($left -or $right)) }
        }
    }
    if ($values.Count -ne 1) { return $true }
    return $values[0]
}

$root = [System.IO.Path]::GetFullPath($RepositoryRoot)
Assert-Path (Join-Path $root 'EqualizerAPO.sln') 'Mixomo solution'
Assert-Path (Join-Path $root 'build.ps1') 'top-level build script'
Assert-Path (Join-Path $root 'scripts\bootstrap-third-party.ps1') 'dependency bootstrap script'

Write-Host 'Mixomo AVX1 hardening patch'
Write-Host "Repository: $root"
Write-Host "Target:     $Triplet / AVX1 (no AVX2, no FMA)"

# -----------------------------------------------------------------------------
# 1. Pin MSVC projects to AdvancedVectorExtensions (/arch:AVX).
#    These are the first-party projects in the v3-exp build graph that currently
#    declare AdvancedVectorExtensions2. The global MSBuild property is also
#    injected into build-local-x64.ps1 below as a second line of defence.
# -----------------------------------------------------------------------------
Write-Step 'Patch first-party MSBuild project ISA settings'

$projectRelativePaths = @(
    'Common.vcxproj',
    'EqualizerAPO\EqualizerAPO.vcxproj',
    'EqApoOutProcHost\EqApoOutProcHost.vcxproj',
    'Benchmark\Benchmark.vcxproj',
    'VoicemeeterClient\VoicemeeterClient.vcxproj',
    'DeviceSelector\DeviceSelector.vcxproj'
)

$patchedProjects = New-Object System.Collections.Generic.List[string]
$totalProjectReplacements = 0
foreach ($relativePath in $projectRelativePaths) {
    $path = Join-Path $root $relativePath
    Assert-Path $path "MSBuild project $relativePath"

    $content = [System.IO.File]::ReadAllText($path)
    $count = [regex]::Matches($content, 'AdvancedVectorExtensions2').Count
    if ($count -gt 0) {
        $content = $content.Replace('AdvancedVectorExtensions2', 'AdvancedVectorExtensions')
        Write-Utf8NoBom $path $content
        $patchedProjects.Add($relativePath)
        $totalProjectReplacements += $count
        Write-Host ("  patched {0} ({1} setting(s))" -f $relativePath, $count)
    }
    else {
        Write-Host "  already AVX1/baseline: $relativePath"
    }
}

if ($totalProjectReplacements -lt 1) {
    Write-Host '  No AVX2 project defaults were present; checking the build override next.'
}

# QMake projects carry their own compiler flags and do not inherit MSBuild properties.
# The current v3-exp branch uses /arch:AVX2 in both Editor/Editor.pro and
# DeviceSelector/DeviceSelector.pro; patch every first-party .pro/.pri file.
Write-Step 'Patch first-party QMake projects to AVX1'
$qmakeFiles = Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object {
    ($_.Extension -in @('.pro', '.pri')) -and
    $_.FullName -notmatch '[\\/](third_party|output|_build|x64|Debug|Release)[\\/]'
}
$qmakePatched = New-Object System.Collections.Generic.List[string]
$qmakeReplacementCount = 0
foreach ($file in $qmakeFiles) {
    $content = [System.IO.File]::ReadAllText($file.FullName)
    $count = [regex]::Matches($content, '(?i)/arch:AVX2').Count
    if ($count -gt 0) {
        $content = [regex]::Replace($content, '(?i)/arch:AVX2', '/arch:AVX')
        Write-Utf8NoBom $file.FullName $content
        $relative = $file.FullName.Substring($root.Length).TrimStart([char[]]@([char]'\', [char]'/' ))
        $qmakePatched.Add($relative)
        $qmakeReplacementCount += $count
        Write-Host ("  patched {0} ({1} AVX2 flag(s))" -f $relative, $count)
    }
}
if ($qmakeReplacementCount -eq 0) { Write-Host '  no explicit AVX2 QMake flags found' }

# -----------------------------------------------------------------------------
# 2. Add a global MSBuild override. This covers the full x64 MSBuild graph,
#    including projects that did not have an explicit ISA element.
# -----------------------------------------------------------------------------
Write-Step 'Enforce AVX1 on every MSBuild x64 target'

$nativeBuildScript = Join-Path $root 'build-local-x64.ps1'
Assert-Path $nativeBuildScript 'native x64 build script'
$nativeContent = [System.IO.File]::ReadAllText($nativeBuildScript)
$isaOverride = '"/p:EnableEnhancedInstructionSet=AdvancedVectorExtensions",'
if (-not $nativeContent.Contains($isaOverride)) {
    $anchor = '"/p:WindowsTargetPlatformVersion=$windowsSdkVersion",'
    $anchorCount = [regex]::Matches($nativeContent, [regex]::Escape($anchor)).Count
    if ($anchorCount -ne 1) {
        throw "Could not safely insert AVX1 MSBuild override: expected one build-local-x64.ps1 anchor, found $anchorCount."
    }
    $replacement = $anchor + [Environment]::NewLine + "`t" + $isaOverride
    $nativeContent = $nativeContent.Replace($anchor, $replacement)
    Write-Utf8NoBom $nativeBuildScript $nativeContent
    Write-Host '  added /p:EnableEnhancedInstructionSet=AdvancedVectorExtensions'
}
else {
    Write-Host '  global AVX1 MSBuild override already present'
}

# Keep the repository's build note honest for this custom compatibility profile.
$readmePath = Join-Path $root 'README.md'
Assert-Path $readmePath 'repository README'
$readmeContent = [System.IO.File]::ReadAllText($readmePath)
$oldIsaNote = 'NOTE: This build was compiled for Windows 10/11 64 bits with AVX2 support only (More compatible with all CPUs). If you need AVX512 support, you''ll need to compile it yourself from this repository.'
$newIsaNote = 'NOTE: This AVX1 compatibility build targets Windows 10/11 x64 with AVX as the maximum generated ISA. AVX2 and FMA are disabled; FFTW is rebuilt with its AVX (not AVX2) feature.'
if ($readmeContent.Contains($oldIsaNote)) {
    $readmeContent = $readmeContent.Replace($oldIsaNote, $newIsaNote)
    Write-Utf8NoBom $readmePath $readmeContent
    Write-Host '  updated README CPU compatibility note'
}
elseif (-not $readmeContent.Contains($newIsaNote)) {
    # The user's fork README is intentionally short and does not contain the
    # upstream AVX2 note. Append the profile instead of rejecting that README.
    $section = "`n`n## AVX1 compatibility profile`n`n" + $newIsaNote + "`n"
    $readmeContent = $readmeContent.TrimEnd() + $section
    Write-Utf8NoBom $readmePath $readmeContent
    Write-Host '  appended AVX1 CPU compatibility note to the fork README'
}
else {
    Write-Host '  README CPU compatibility note already updated'
}


# The upstream SSE2 fallback accidentally uses FMA3 XMM intrinsics. AVX1 does
# not imply FMA3 (notably, Ivy Bridge supports AVX but not FMA3), so express
# these four operations using SSE2 multiply/add/subtract intrinsics instead.
Write-Step 'Replace FMA3 intrinsics in the baseline SSE2 convolution path'
$hybridPath = Join-Path $root 'libHybridConv-0.1.1\libHybridConv_eapo.cpp'
Assert-Path $hybridPath 'libHybridConv source file'
$hybridContent = [System.IO.File]::ReadAllText($hybridPath)
$sseStartToken = '// SSE2: 2 doubles at a time.'
$sseEndToken = '// Scalar tail (and works for ARM64 too).'
$sseStart = $hybridContent.IndexOf($sseStartToken, [System.StringComparison]::Ordinal)
if ($sseStart -lt 0) { throw 'Could not locate the baseline SSE2 convolution block in libHybridConv_eapo.cpp.' }
$sseEnd = $hybridContent.IndexOf($sseEndToken, $sseStart, [System.StringComparison]::Ordinal)
if ($sseEnd -lt 0) { throw 'Could not locate the end of the baseline SSE2 convolution block.' }
$sseBlock = $hybridContent.Substring($sseStart, $sseEnd - $sseStart)
$fmaReplacements = @(
    [pscustomobject]@{ Old = '_mm_fmadd_pd(xr, hr, yr);'; New = '_mm_add_pd(_mm_mul_pd(xr, hr), yr);' },
    [pscustomobject]@{ Old = '_mm_fnmadd_pd(xi, hi, yr);'; New = '_mm_sub_pd(yr, _mm_mul_pd(xi, hi));' },
    [pscustomobject]@{ Old = '_mm_fmadd_pd(xr, hi, yi);'; New = '_mm_add_pd(_mm_mul_pd(xr, hi), yi);' },
    [pscustomobject]@{ Old = '_mm_fmadd_pd(xi, hr, yi);'; New = '_mm_add_pd(_mm_mul_pd(xi, hr), yi);' }
)
$fmaSourceEdits = 0
foreach ($replacement in $fmaReplacements) {
    if ($sseBlock.Contains($replacement.Old)) {
        $sseBlock = $sseBlock.Replace($replacement.Old, $replacement.New)
        $fmaSourceEdits++
    }
    elseif (-not $sseBlock.Contains($replacement.New)) {
        throw "Unexpected SSE2 convolution source: neither expected FMA nor AVX1-safe replacement was found: $($replacement.Old)"
    }
}
if ([regex]::IsMatch($sseBlock, '\b_mm_(?:fmadd|fnmadd)_pd\s*\(')) {
    throw 'FMA3 intrinsics remain in the baseline SSE2 convolution block.'
}
if ($fmaSourceEdits -gt 0) {
    $hybridContent = $hybridContent.Substring(0, $sseStart) + $sseBlock + $hybridContent.Substring($sseEnd)
    Write-Utf8NoBom $hybridPath $hybridContent
    Write-Host "  replaced $fmaSourceEdits baseline SSE2 FMA3 operations with SSE2 mul/add/sub"
}
else {
    Write-Host '  baseline SSE2 convolution block already uses FMA-free SSE2 operations'
}

# -----------------------------------------------------------------------------
# 3. Scan first-party source/configuration for AVX2- or FMA-only constructs.
#    AVX1 floating-point intrinsics (_mm256_add_ps, _mm256_mul_ps, etc.) are
#    allowed. AVX2 integer-vector operations and FMA are not.
# -----------------------------------------------------------------------------
Write-Step 'Audit active AVX1 source paths for AVX2/FMA-only constructs'

$sourceExtensions = @('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.inl', '.inc')
$excludedPathParts = @('\.git\', '\third_party\', '\output\', '\_build\', '\x64\', '\Debug\', '\Release\')
$avx2Patterns = @(
    '\b_M_AVX2\b',
    '\b__AVX2__\b',
    '\b_M_AVX512F\b',
    '\b__AVX512[A-Z0-9_]*__\b',
    '\b_mm512_[A-Za-z0-9_]+\b',
    '\b_mm256_(?:add|sub|mullo|mulhi|madd|cmpeq|cmpgt|min|max|blend|shuffle)_epi(?:8|16|32|64)\b',
    '\b_mm256_(?:and|or|xor)_si256\b',
    '\b_mm256_(?:permutevar8x32|i32gather|i64gather|mask_i32gather|mask_i64gather)\w*\b',
    '\b_mm256_(?:sllv|srlv|srav)_epi(?:32|64)\b',
    '\b_mm256_(?:broadcast[bwdq]|abs_epi|sign_epi|packus_epi|packs_epi)\w*\b',
    '\b_mm256_(?:fmadd|fmsub|fnmadd|fnmsub)_[a-z0-9_]+\b',
    '\b_M_FMA\b',
    '\b__FMA__\b',
    '\b_mm_(?:fmadd|fnmadd|fmsub|fnmsub)_[a-z0-9_]+\b'
)

$sourceFiles = Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object {
    $include = $sourceExtensions -contains $_.Extension.ToLowerInvariant()
    foreach ($part in $excludedPathParts) {
        if ($_.FullName.IndexOf($part, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $include = $false
            break
        }
    }
    $include
}

$sourceHits = New-Object System.Collections.Generic.List[string]
$inactiveAvxBranches = 0
foreach ($file in $sourceFiles) {
    $lineNumber = 0
    $active = $true
    $conditionalStack = New-Object System.Collections.Generic.List[object]
    foreach ($line in [System.IO.File]::ReadLines($file.FullName)) {
        $lineNumber++
        $directive = [regex]::Match($line, '^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$')
        if ($directive.Success) {
            $kind = $directive.Groups[1].Value
            $argument = $directive.Groups[2].Value.Trim()
            switch ($kind) {
                { $_ -eq 'if' -or $_ -eq 'ifdef' -or $_ -eq 'ifndef' } {
                    if ($kind -eq 'ifdef') {
                        $condition = Test-Avx1PreprocessorCondition ("defined($argument)")
                    }
                    elseif ($kind -eq 'ifndef') {
                        $condition = Test-Avx1PreprocessorCondition ("!defined($argument)")
                    }
                    else {
                        $condition = Test-Avx1PreprocessorCondition $argument
                    }
                    $frame = [pscustomobject]@{
                        ParentActive = $active
                        BranchTaken = [bool]$condition
                        CurrentActive = ([bool]$active -and [bool]$condition)
                        ElseSeen = $false
                    }
                    $conditionalStack.Add($frame)
                    $active = $frame.CurrentActive
                    if (-not $active) { $inactiveAvxBranches++ }
                    break
                }
                'elif' {
                    if ($conditionalStack.Count -eq 0) { throw "Unmatched #elif in $($file.FullName):$lineNumber" }
                    $frame = $conditionalStack[$conditionalStack.Count - 1]
                    if ($frame.ElseSeen) { throw "#elif after #else in $($file.FullName):$lineNumber" }
                    $condition = Test-Avx1PreprocessorCondition $argument
                    $branch = $frame.ParentActive -and (-not $frame.BranchTaken) -and $condition
                    if ($condition) { $frame.BranchTaken = $true }
                    $frame.CurrentActive = [bool]$branch
                    $active = $frame.CurrentActive
                    if (-not $active) { $inactiveAvxBranches++ }
                    break
                }
                'else' {
                    if ($conditionalStack.Count -eq 0) { throw "Unmatched #else in $($file.FullName):$lineNumber" }
                    $frame = $conditionalStack[$conditionalStack.Count - 1]
                    if ($frame.ElseSeen) { throw "Duplicate #else in $($file.FullName):$lineNumber" }
                    $frame.ElseSeen = $true
                    $branch = $frame.ParentActive -and (-not $frame.BranchTaken)
                    $frame.BranchTaken = $true
                    $frame.CurrentActive = [bool]$branch
                    $active = $frame.CurrentActive
                    if (-not $active) { $inactiveAvxBranches++ }
                    break
                }
                'endif' {
                    if ($conditionalStack.Count -eq 0) { throw "Unmatched #endif in $($file.FullName):$lineNumber" }
                    $frame = $conditionalStack[$conditionalStack.Count - 1]
                    $conditionalStack.RemoveAt($conditionalStack.Count - 1)
                    $active = [bool]$frame.ParentActive
                    break
                }
            }
            continue
        }
        if (-not $active) { continue }
        foreach ($pattern in $avx2Patterns) {
            if ($line -match $pattern) {
                $relative = $file.FullName.Substring($root.Length).TrimStart([char[]]@([char]'\', [char]'/' ))
                $sourceHits.Add(("{0}:{1}: {2}" -f $relative, $lineNumber, $line.Trim()))
                break
            }
        }
    }
    if ($conditionalStack.Count -ne 0) {
        throw "Unbalanced preprocessor conditional directives in $($file.FullName)."
    }
}

if ($sourceHits.Count -gt 0) {
    $sourceHits | ForEach-Object { Write-Host "  active AVX2/FMA source hit: $_" -ForegroundColor Red }
    throw 'The AVX1-active source path still contains AVX2/FMA-only constructs. Fix the active source path before building.'
}
Write-Host ("  scanned {0} first-party source files; no forbidden constructs in active AVX1 branches" -f @($sourceFiles).Count)
Write-Host ("  ignored {0} inactive conditional branches (AVX2/AVX-512 paths excluded by the AVX1 target)" -f $inactiveAvxBranches)

# Audit first-party project/build metadata for remaining explicit AVX2 compiler flags.
$configExtensions = @('.vcxproj', '.props', '.targets', '.cmake', '.pro', '.pri')
$configFiles = Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object {
    $include = $configExtensions -contains $_.Extension.ToLowerInvariant()
    foreach ($part in $excludedPathParts) {
        if ($_.FullName.IndexOf($part, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $include = $false
            break
        }
    }
    $include
}
$configPatterns = @('AdvancedVectorExtensions2', 'AdvancedVectorExtensions512', '/arch:AVX2', '/arch:AVX512', '/arch:AVX10.1', '/arch:AVX10.2', '-mavx2', '-mfma', '-mavx512')
$configHits = New-Object System.Collections.Generic.List[string]
foreach ($file in $configFiles) {
    $text = [System.IO.File]::ReadAllText($file.FullName)
    foreach ($pattern in $configPatterns) {
        if ($text -match [regex]::Escape($pattern)) {
            $relative = $file.FullName.Substring($root.Length).TrimStart([char[]]@([char]'\', [char]'/'))
            $configHits.Add("$relative contains '$pattern'")
        }
    }
}
if ($configHits.Count -gt 0) {
    $configHits | ForEach-Object { Write-Host "  compiler-setting hit: $_" -ForegroundColor Red }
    throw 'AVX2/FMA compiler settings remain in first-party build metadata.'
}
Write-Host '  no explicit AVX2/FMA compiler settings remain in first-party build metadata'

# -----------------------------------------------------------------------------
# 4. Pin vcpkg and rebuild the dependency cache from the manifest. The existing
#    v3-exp cache is not trusted because it was produced for the AVX2 feature.
# -----------------------------------------------------------------------------
Write-Step 'Prepare pinned vcpkg toolchain'

$gitCommand = Get-Command git.exe -ErrorAction SilentlyContinue
if ($null -eq $gitCommand) { $gitCommand = Get-Command git -ErrorAction SilentlyContinue }
if ($null -eq $gitCommand) { throw 'git is required to fetch the pinned vcpkg release.' }
$gitExe = $gitCommand.Source

if ($env:RUNNER_TEMP) {
    $toolRoot = Join-Path $env:RUNNER_TEMP "mixomo-vcpkg-$VcpkgTag"
}
else {
    $toolRoot = Join-Path (Join-Path $root 'third_party\tools') "vcpkg-$VcpkgTag"
}

$vcpkgExe = Join-Path $toolRoot 'vcpkg.exe'
$tagMarker = Join-Path $toolRoot '.mixomo-vcpkg-tag'
$toolIsValid = $false
if ((Test-Path -LiteralPath $vcpkgExe) -and (Test-Path -LiteralPath $tagMarker)) {
    $marker = [System.IO.File]::ReadAllText($tagMarker).Trim()
    $actualTag = (& $gitExe -C $toolRoot describe --tags --exact-match 2>$null)
    $actualTagText = if ($null -ne $actualTag) { $actualTag.Trim() } else { '' }
    $toolIsValid = ($marker -eq $VcpkgTag) -and ($LASTEXITCODE -eq 0) -and ($actualTagText -eq $VcpkgTag)
}

if (-not $toolIsValid) {
    if (Test-Path -LiteralPath $toolRoot) {
        Remove-Item -LiteralPath $toolRoot -Recurse -Force
    }
    $toolParent = Split-Path -Parent $toolRoot
    New-Item -ItemType Directory -Force -Path $toolParent | Out-Null

    & $gitExe clone --depth 1 --branch $VcpkgTag 'https://github.com/microsoft/vcpkg.git' $toolRoot
    if ($LASTEXITCODE -ne 0) { throw "Could not clone microsoft/vcpkg tag $VcpkgTag (exit $LASTEXITCODE)." }

    $bootstrap = Join-Path $toolRoot 'bootstrap-vcpkg.bat'
    Assert-Path $bootstrap 'vcpkg bootstrap script'
    & $bootstrap -disableMetrics
    if ($LASTEXITCODE -ne 0) { throw "vcpkg bootstrap failed (exit $LASTEXITCODE)." }
    Write-Utf8NoBom $tagMarker $VcpkgTag
}
else {
    Write-Host "  reusing pinned vcpkg $VcpkgTag"
}

Assert-Path $vcpkgExe 'vcpkg executable'
$baseline = (& $gitExe -C $toolRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $baseline -notmatch '^[0-9a-f]{40}$') {
    throw 'Could not obtain the full pinned vcpkg commit for builtin-baseline.'
}
Write-Host "  vcpkg tag: $VcpkgTag"
Write-Host "  registry baseline: $baseline"

# -----------------------------------------------------------------------------
# 5. Rewrite the manifest feature from fftw3[threads,avx2] to fftw3[threads,avx]
#    and pin the builtin registry baseline to the same vcpkg commit.
# -----------------------------------------------------------------------------
Write-Step 'Patch vcpkg manifest to FFTW AVX1'

$manifestPath = Join-Path $root 'vcpkg.json'
Assert-Path $manifestPath 'root vcpkg manifest'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

if ($null -eq $manifest.dependencies) {
    throw 'vcpkg.json has no dependencies array; refusing to guess the manifest layout.'
}

$fftwMatches = @($manifest.dependencies | Where-Object { $_ -isnot [string] -and $_.name -eq 'fftw3' })
if ($fftwMatches.Count -ne 1) {
    throw "Expected exactly one object dependency named 'fftw3'; found $($fftwMatches.Count)."
}
$fftw = $fftwMatches[0]
$features = @($fftw.features | Where-Object { $_ -ne 'avx2' -and $_ -ne 'avx' })
if ($features -notcontains 'threads') {
    throw "Expected FFTW 'threads' feature in vcpkg.json; found: $($fftw.features -join ', ')."
}
$fftw.features = @($features + 'avx')

$otherAvx2 = @($manifest.dependencies | Where-Object {
    $_ -isnot [string] -and $_.name -ne 'fftw3' -and @($_.features) -contains 'avx2'
})
if ($otherAvx2.Count -gt 0) {
    throw "Unexpected AVX2-enabled vcpkg dependencies found: $(($otherAvx2 | ForEach-Object { $_.name }) -join ', '). Review them manually."
}

$manifest | Add-Member -NotePropertyName 'builtin-baseline' -NotePropertyValue $baseline -Force
$manifestJson = ConvertTo-Json -InputObject $manifest -Depth 50
Write-Utf8NoBom $manifestPath ($manifestJson + [Environment]::NewLine)

$manifestCheck = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$fftwCheck = @($manifestCheck.dependencies | Where-Object { $_ -isnot [string] -and $_.name -eq 'fftw3' })[0]
if (@($fftwCheck.features) -contains 'avx2' -or @($fftwCheck.features) -notcontains 'avx' -or $manifestCheck.'builtin-baseline' -ne $baseline) {
    throw 'Post-write vcpkg manifest verification failed.'
}
Write-Host "  FFTW features: $($fftwCheck.features -join ', ')"
Write-Host "  builtin-baseline: $($manifestCheck.'builtin-baseline')"

# -----------------------------------------------------------------------------
# 6. Remove the prebuilt AVX2 dependency cache and install a clean AVX1 cache.
#    This is essential: changing vcpkg.json alone does not rewrite existing DLLs.
# -----------------------------------------------------------------------------
Write-Step 'Rebuild third_party dependency cache without AVX2 binaries'

$installRoot = Join-Path $root 'third_party\vcpkg_installed'
if (Test-Path -LiteralPath $installRoot) {
    Write-Host "  removing old dependency cache: $installRoot"
    Remove-Item -LiteralPath $installRoot -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $installRoot | Out-Null

$env:VCPKG_ROOT = $toolRoot
$env:VCPKG_DEFAULT_TRIPLET = $Triplet
$env:VCPKG_DEFAULT_HOST_TRIPLET = $Triplet
$env:VCPKG_BINARY_SOURCES = 'clear'

$installArguments = @(
    'install',
    "--triplet=$Triplet",
    "--host-triplet=$Triplet",
    "--x-manifest-root=$root",
    "--x-install-root=$installRoot",
    '--disable-metrics',
    '--binarysource=clear'
)

Push-Location $root
try {
    & $vcpkgExe @installArguments
    $vcpkgExit = $LASTEXITCODE
}
finally {
    Pop-Location
}
if ($vcpkgExit -ne 0) {
    throw "AVX1 vcpkg dependency installation failed (exit $vcpkgExit). Do not continue to the main build."
}

$requiredDependencyFiles = @(
    'include\sndfile.h',
    'include\fftw3.h',
    'lib\sndfile.lib',
    'lib\fftw3.lib',
    'bin\sndfile.dll',
    'bin\fftw3.dll'
)
$missingDependencyFiles = @($requiredDependencyFiles | Where-Object {
    -not (Test-Path -LiteralPath (Join-Path $installRoot (Join-Path $Triplet $_)))
})
if ($missingDependencyFiles.Count -gt 0) {
    throw "Fresh AVX1 dependency cache is incomplete: $($missingDependencyFiles -join ', ')."
}
Write-Host '  fresh x64-windows FFTW/libsndfile headers, libraries and DLLs verified'

# -----------------------------------------------------------------------------
# 7. Emit a build report consumed by the GitHub Actions artifact step.
# -----------------------------------------------------------------------------
Write-Step 'Write AVX1 build-patch report'

$reportDirectory = Join-Path $root 'output\build'
New-Item -ItemType Directory -Force -Path $reportDirectory | Out-Null
$reportPath = Join-Path $reportDirectory 'avx1-build-patch-report.txt'
$reportLines = @(
    'Mixomo AVX1 build patch',
    "UTC: $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "Repository: $root",
    "Triplet: $Triplet",
    'MSVC ISA: AdvancedVectorExtensions (/arch:AVX)',
    'FFTW features: threads,avx',
    'AVX2: disabled',
    'FMA: disabled',
    "vcpkg tag: $VcpkgTag",
    "vcpkg commit: $baseline",
    "Project settings changed: $totalProjectReplacements",
    "Projects modified: $($patchedProjects -join ', ')",
    "QMake AVX2 flags replaced: $qmakeReplacementCount",
    "QMake projects modified: $($qmakePatched -join ', ')",
    "Dependency install root: $installRoot",
    'Dependency cache was deleted and rebuilt from the pinned vcpkg manifest.',
    'Source scan: no forbidden AVX2/FMA intrinsics in AVX1-active preprocessor branches.',
    'Baseline libHybridConv SSE2 fallback: FMA3 replaced by SSE2 multiply/add/subtract.'
)
Write-Utf8NoBom $reportPath ($reportLines -join [Environment]::NewLine)

Write-Host "`nAVX1 patch completed successfully." -ForegroundColor Green
Write-Host "Report: $reportPath"
Write-Host 'Next step: run the repository build.ps1 / scripts\build-installer-x64.ps1 workflow.'
