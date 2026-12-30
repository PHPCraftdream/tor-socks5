# Установщик готовых бинарников tor-socks5 (Windows x86_64).
# Windows PowerShell 5.1/7, без прав администратора. Источник: GitHub releases
# (latest или -Version), зеркальный -BaseUrl (всегда с явным -Version, БЕЗ
# обращений к API) или офлайн-каталог ассетов -FromDir. Владение установленных
# файлов отслеживается marker-файлом. Каталог установки добавляется в Path
# ТЕКУЩЕГО пользователя ПО УМОЛЧАНИЮ (-NoAddToPath — opt-out); добавленная запись
# фиксируется в marker-файле, uninstall убирает ТОЛЬКО её. В конце установки и
# удаления печатаются ТОЧНЫЕ команды обновления Path для ТЕКУЩЕГО терминала
# (PowerShell-литерал экранируется; cmd-команда печатается ТОЛЬКО если каталог
# не содержит спецсимволов cmd). Uninstall вызывает "stop" УСТАНОВЛЕННОГО
# бинарника; это только останавливает процесс и НЕ меняет регистрацию автозапуска.
# Убирать запись Path он начинает ТОЛЬКО после того, как остановка
# и перенос бинарника прошли успешно — при сбое удаления запись Path
# восстанавливается (rollback).
# Legacy-бинарник (нет подкоманды "stop") моделируется как НЕнулевой код
# выхода 2: он логируется и удаление ПРОДОЛЖАЕТСЯ. ГЕНУИННЫЙ сбой ЗАПУСКА
# (исключение Start-Process, неисполняемый файл) и ГЕНУИННЫЙ сбой остановки
# (ненулевой код, таймаут) прерывают удаление: бинарник сохраняется.
[CmdletBinding()]
param(
    [string]$InstallDir = $env:TOR_SOCKS5_INSTALL_DIR,   # каталог установки (%LOCALAPPDATA%\Programs\tor-socks5)
    [string]$Version = $env:TOR_SOCKS5_VERSION,          # версия релиза: "v1.2.3" или "1.2.3" (latest)
    [string]$BaseUrl = $env:TOR_SOCKS5_BASE_URL,         # базовый URL/каталог ассетов (https/http/file:// или путь); требует -Version; несовместим с -FromDir
    [string]$FromDir = $env:TOR_SOCKS5_FROM_DIR,         # офлайн-каталог с ассетами релиза; несовместим с -BaseUrl
    [string]$Proxy = '',                                 # HTTP-прокси для запроса релиза и загрузок
    [switch]$NoAddToPath,                                # opt-out: НЕ добавлять каталог установки в Path текущего пользователя
    [switch]$AddToPath,                                  # (принимается для совместимости: Path и так добавляется по умолчанию)
    [switch]$Quiet,                                      # тихий режим: только ошибки
    [switch]$Help,                                       # справка
    [switch]$Uninstall                                   # удалить файлы, установленные этим установщиком (по marker-файлу)
)
$ErrorActionPreference = 'Stop'
if ($Quiet) { $ProgressPreference = 'SilentlyContinue' }
Set-StrictMode -Version 2
if ($PSVersionTable.PSVersion.Major -lt 6) { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 }
$RepoOwner = 'PHPCraftdream'
$RepoName = 'tor-socks5'
$BinName = 'tor-socks5.exe'
$TargetTriple = 'x86_64-pc-windows-msvc'
$LicenseNames = @('LICENSE-MIT', 'LICENSE-APACHE')
$LicenseDirName = 'tor-socks5-licenses'
$MarkerLeaf = '.tor-socks5-installer'
$MarkerMagic = 'tor-socks5 installer-owned'
function ConvertTo-PsSingleQuoted([string]$Value) { return "'" + $Value.Replace("'", "''") + "'" }
function Test-SafeForCmdQuoted([string]$Value) {
    # спецсимволы cmd (% ! ^ & | < > " и переводы строк) ломают разбор строки
    # set "PATH=..." — для такого каталога cmd-команда НЕ печатается вовсе
    foreach ($ch in @('%', '!', '^', '&', '|', '<', '>', '"')) {
        if ($Value.Contains($ch)) { return $false }
    }
    return $true
}
function Show-PathRefreshInstructions([string]$DirPath) {
    # ТОЧНЫЕ команды для ТЕКУЩЕГО терминала: реестр меняет только НОВЫЕ терминалы
    $lit = ConvertTo-PsSingleQuoted $DirPath
    Info 'Запись Path обновлена в реестре (в новых терминалах сразу); для ТЕКУЩЕГО терминала выполните:'
    Info ('  PowerShell:  $env:Path = $env:Path + ";" + ' + $lit)
    if (Test-SafeForCmdQuoted $DirPath) {
        Info ('  cmd:         set "PATH=%PATH%;' + $DirPath + '"')
    }
    else {
        Info '  cmd:         каталог содержит спецсимволы cmd — откройте новый терминал'
    }
}
function Show-PathRemovalInstructions([string]$DirPath) {
    $lit = ConvertTo-PsSingleQuoted $DirPath
    Info 'Запись Path удалена из реестра (в новых терминалах её уже нет); ТЕКУЩИЙ терминал мог унаследовать старый Path, выполните:'
    Info ('  PowerShell:  $env:Path = ($env:Path -split ";" | Where-Object { $_ -ne ' + $lit + ' }) -join ";"')
    # для cmd точной односрочной команды нет: печатаем только совет открыть новый терминал
    Info '  cmd:         откройте новый терминал'
}
function Invoke-BinaryStopSafely([string]$BinaryPath) {
    # Возвращает $true, когда удаление можно продолжать:
    #  - бинарника нет — останавливать нечего;
    #  - LEGACY-бинарник без подкоманды "stop": процесс стартовал и вернул
    #    НЕнулевой код 2 — это модель отсутствующей подкоманды, процесс с таким
    #    файлом не является запущенной службой; логируется, удаление продолжается;
    #  - команда "stop" отработала с кодом 0.
    # ГЕНУИННЫЙ сбой ЗАПУСКА (Start-Process выбросил исключение — неисполняемый
    # файл и т.п.) и ГЕНУИННЫЙ сбой остановки (любой другой ненулевой код,
    # таймаут) возвращают $false: удаление прерывается, бинарник НЕ удаляется.
    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) { return $true }
    Info "Останавливаю запущенный экземпляр (если он есть): $BinaryPath stop"
    $proc = $null
    try { $proc = Start-Process -FilePath $BinaryPath -ArgumentList @('stop') -WindowStyle Hidden -PassThru }
    catch { Info "запуск остановки невозможен — удаление прервано: $($_.Exception.Message)"; return $false }
    try {
        if (-not $proc.WaitForExit(300000)) {
            Info 'остановка не завершилась за 300 c (медленная штатная остановка НЕ прерывается Kill-ом) — таймаут, удаление прервано'
            return $false
        }
        $code = [int]$proc.ExitCode
        if ($code -eq 2) { Info 'остановка вернула код 2 (legacy-бинарник без подкоманды stop) — продолжаю удаление'; return $true }
        if ($code -ne 0) { Info "остановка вернула код $code — сервис не остановлен, удаление прервано"; return $false }
        Info 'сервис остановлен'
        return $true
    }
    catch { Info "не удалось дождаться остановки — удаление прервано: $($_.Exception.Message)"; return $false }
    finally { try { $proc.Dispose() } catch { } }
}
function Fail([string]$Message) { Write-Error "Ошибка: $Message" -ErrorAction Stop }
function Info([string]$Message) { if (-not $Quiet) { Write-Host $Message } }
function Show-Help {
    @"

Установка/удаление tor-socks5 (Windows x86_64, PowerShell 5.1/7)

Использование: install.ps1 [-InstallDir DIR] [-Version VER] [-BaseUrl URL]
                [-FromDir DIR] [-Proxy URL] [-NoAddToPath] [-Quiet]
                install.ps1 -Uninstall [-InstallDir DIR] [-Quiet]
                install.ps1 -Help

Без параметров: последняя стабильная версия из GitHub releases.
  -Version     конкретная версия ('v1.2.3' или '1.2.3')
  -BaseUrl     базовый URL/каталог ассетов релиза (https/http/file:// или
               локальный путь); ассеты лежат непосредственно в базе;
               требует -Version и НИКОГДА не обращается к GitHub API
  -FromDir     офлайн-каталог с ассетами релиза; версия выводится из имён
               файлов, если -Version не задан; несовместим с -BaseUrl
  -Proxy       HTTP-прокси для запроса релиза и загрузок
  -NoAddToPath НЕ добавлять каталог установки в Path текущего пользователя
               (по умолчанию каталог ДОБАВЛЯЕТСЯ; добавленная запись
               фиксируется в marker-файле и убирается при -Uninstall)
  -Quiet       только ошибки
  -Uninstall   остановить запущенный экземпляр установленным бинарником
               (только "stop", без изменения регистраций автозапуска;
               генуинный сбой запуска или остановки — ненулевой код
               (кроме 2 = legacy-бинарник без "stop") или таймаут —
               ПРЕРЫВАЕТ удаление, бинарник сохраняется) и удалить только файлы,
               записанные в marker-файле установщика. Если для бинарника
               остались регистрации автозапуска, удаление отклоняется ДО stop,
               без изменения регистраций; отключите каждую командой disable
               для соответствующей конфигурации.
  -Help        эта справка

Переменные окружения: TOR_SOCKS5_VERSION, TOR_SOCKS5_INSTALL_DIR,
TOR_SOCKS5_BASE_URL, TOR_SOCKS5_FROM_DIR (значения по умолчанию параметров).

Коды выхода: 0 — успех; 1 — ошибка (сообщение начинается с "Ошибка:").
"@ | Write-Host
}
function Test-IsWindowsHost {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { return $false }
    return $true
}
function Get-OsArch {
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    return $arch
}
function Resolve-InstallDir([string]$Requested) {
    if ($Requested) { return $Requested }
    $localAppData = $env:LOCALAPPDATA
    if (-not $localAppData) { Fail 'не найден LOCALAPPDATA; укажите -InstallDir' }
    return (Join-Path $localAppData 'Programs\tor-socks5')
}
function Test-SafeTag([string]$Tag) {
    if ($Tag -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z') { Fail "некорректный тег релиза: $Tag" }
}
function Resolve-VersionTag([string]$Requested) {
    if (-not $Requested) { Fail 'версия не задана' }
    $tag = $Requested.Trim()
    if ($tag -notmatch '\A(?i:v)') { $tag = "v$tag" }
    Test-SafeTag $tag
    return $tag
}
function Get-ReleaseObject {
    param([string]$Tag, [string]$ProxyString)
    $uri = if ($Tag) { "https://api.github.com/repos/$RepoOwner/$RepoName/releases/tags/$Tag" }
    else { "https://api.github.com/repos/$RepoOwner/$RepoName/releases/latest" }
    $irmArgs = @{ Uri = $uri; Method = 'Get'; TimeoutSec = 60; MaximumRedirection = 0
        Headers = @{ 'User-Agent' = "$RepoName-installer" } }
    if ($ProxyString) { $irmArgs['Proxy'] = $ProxyString }
    $release = Invoke-RestMethod @irmArgs
    if (-not $release) { Fail 'пустой ответ GitHub API' }
    if ($release.draft) { Fail 'релиз помечен как draft' }
    if ($release.prerelease) { Fail 'релиз помечен как prerelease' }
    if (-not ([string]$release.tag_name)) { Fail 'пустой тег релиза' }
    if ($Tag -and -not [String]::Equals([string]$release.tag_name, $Tag, [StringComparison]::Ordinal)) { Fail "API вернул неожидаемый тег: $($release.tag_name) (ожидалось $Tag)" }
    return $release
}
function Get-ExactAsset {
    param($Release, [string]$AssetName)
    $found = @($Release.assets | Where-Object { [String]::Equals($_.name, $AssetName, [StringComparison]::Ordinal) })
    if ($found.Count -eq 0) { return $null }
    if ($found.Count -gt 1) { Fail "ожидался ровно один ассет '$AssetName', найдено: $($found.Count)" }
    return [string]$found[0].browser_download_url
}
function Assert-AssetDownloadUrl([string]$Url, [string]$Tag, [string]$AssetName) {
    if (-not $Url.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) { Fail "URL ассета не HTTPS: $Url" }
    $u = [Uri]$Url
    if ($u.Scheme -ne 'https') { Fail "URL ассета не HTTPS: $Url" }
    if ($u.Host -ne 'github.com') { Fail "неожидаемый хост URL ассета: $($u.Host)" }
    if ($u.UserInfo) { Fail "URL ассета содержит userinfo: $Url" }
    if ($u.Query -or $u.Fragment) { Fail "URL ассета содержит query/fragment: $Url" }
    if ($u.IsDefaultPort -eq $false) { Fail "URL ассета содержит нестандартный порт: $Url" }
    $expectedPath = "/$RepoOwner/$RepoName/releases/download/$Tag/$AssetName"
    if (-not [String]::Equals($u.AbsolutePath, $expectedPath, [StringComparison]::Ordinal)) { Fail "неожидаемый путь URL ассета: $($u.AbsolutePath)" }
}
# .NET вместо Get-FileHash: при унаследованном от pwsh 7 PSModulePath
# Windows PowerShell 5.1 этого командлета не находит.
function Get-LowercaseSha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try { $bytes = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}
function Test-ChecksumFile([string]$ChecksumPath, [string]$ArchiveName) {
    $raw = [System.IO.File]::ReadAllText($ChecksumPath)
    if ($raw -notmatch '\A([0-9a-fA-F]{64})(?:  | \*)([^\r\n]+)(?:\r?\n)?\z') { Fail 'не удалось разобрать checksum-файл (ожидается одна строка: hex + два пробела или " *" + имя)' }
    $hash = $Matches[1].ToLowerInvariant()
    $name = $Matches[2]
    if (-not [String]::Equals($name, $ArchiveName, [StringComparison]::Ordinal)) { Fail "неожидаемое имя файла в checksum: '$name'" }
    return $hash
}
function Get-HashFromSumsFile([string]$SumsPath, [string]$ArchiveName) {
    $raw = [System.IO.File]::ReadAllText($SumsPath)
    if (-not $raw) { Fail 'SHA256SUMS пуст' }
    if ($raw.EndsWith("`r`n", [StringComparison]::Ordinal)) { $raw = $raw.Substring(0, $raw.Length - 2) }
    elseif ($raw.EndsWith("`n", [StringComparison]::Ordinal)) { $raw = $raw.Substring(0, $raw.Length - 1) }
    if (-not $raw) { Fail 'SHA256SUMS пуст' }
    $matched = $null
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line -notmatch '\A([0-9a-fA-F]{64})(?:  | \*)([^\r\n]+)\z') { Fail 'SHA256SUMS содержит неразборчивую строку (ожидается hex + два пробела или " *" + имя)' }
        if ([String]::Equals($Matches[2], $ArchiveName, [StringComparison]::Ordinal)) {
            if ($matched) { Fail "SHA256SUMS содержит несколько записей для '$ArchiveName'" }
            $matched = $Matches[1].ToLowerInvariant()
        }
    }
    if (-not $matched) { Fail "SHA256SUMS не содержит записи для '$ArchiveName'" }
    return $matched
}
function Expand-AllowedEntries([string]$ZipPath, $StreamMap) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = $null
    $openStreams = @()
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
        $seen = @{}
        $exeSeen = $false
        foreach ($entry in $zip.Entries) {
            $name = [string]$entry.FullName
            if ($seen.ContainsKey($name)) { Fail "в архиве дубликат entry: $name" }
            $seen[$name] = $true
            if ($name -ne $BinName -and $LicenseNames -cnotcontains $name) { Fail "в архиве неожидаемый файл: $name" }
            if ($name -eq $BinName) {
                if ($exeSeen) { Fail "в архиве дубликат entry: $name" }
                $exeSeen = $true
            }
            if ($entry.Length -le 0) { Fail "payload entry '$name' в архиве пуст" }
            $ext = [int]$entry.ExternalAttributes
            if (($ext -band 0x10) -ne 0) { Fail "entry '$name' помечен как каталог (ExternalAttributes)" }
            $unixMode = ($ext -shr 16) -band 0xFFFF
            $unixType = $unixMode -band 0xF000
            if ($unixMode -ne 0 -and $unixType -ne 0 -and $unixType -ne 0x8000) { Fail "entry '$name' не является обычным файлом (unix-тип в ExternalAttributes)" }
        }
        if (-not $exeSeen) { Fail "в архиве нет '$BinName'" }
        foreach ($entry in $zip.Entries) {
            $target = $StreamMap[[string]$entry.FullName]
            $entryStream = $entry.Open()
            $openStreams += $entryStream
            $entryStream.CopyTo($target)
            $target.Flush()
        }
    }
    finally {
        foreach ($s in $openStreams) { $s.Dispose() }
        if ($zip) { $zip.Dispose() }
    }
}
function Get-AssetWithRedirectChecks {
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$OutFile,
        [string[]]$AllowedSchemes = @('https'),
        [ValidateSet('github', 'open')][string]$Mode = 'github', [string]$ProxyString)
    $current = [Uri]$Uri
    $headers = @{ 'User-Agent' = "$RepoName-installer" }
    $allowedCdnHosts = @('objects.githubusercontent.com', 'release-assets.githubusercontent.com')
    $expectedPath = $current.AbsolutePath
    for ($hop = 0; ; $hop++) {
        if ($hop -gt 10) { Fail 'слишком много перенаправлений (>10)' }
        if ($AllowedSchemes -cnotcontains $current.Scheme) { Fail "перенаправление в запрещённую схему '$($current.Scheme)': $current" }
        if ($current.UserInfo) { Fail "перенаправление с userinfo запрещено: $current" }
        if (-not $current.IsDefaultPort) { Fail "перенаправление на нестандартный порт запрещено: $current" }
        if ($Mode -eq 'github') {
            if ($current.Host -eq 'github.com') {
                if (-not [String]::Equals($current.AbsolutePath, $expectedPath, [StringComparison]::Ordinal)) { Fail "неожидаемый путь download URL: $($current.AbsolutePath)" }
            }
            elseif ($allowedCdnHosts -cnotcontains $current.Host) { Fail "неожидаемый хост перенаправления: $($current.Host)" }
        }
        try {
            $iwrArgs = @{ Uri = $current; MaximumRedirection = 0; UseBasicParsing = $true
                TimeoutSec = 600; Headers = $headers; OutFile = $OutFile }
            if ($ProxyString) { $iwrArgs['Proxy'] = $ProxyString }
            Invoke-WebRequest @iwrArgs | Out-Null
            break   # 2xx: файл записан
        }
        catch {
            $resp = $null
            $e = $_.Exception
            while ($e) {
                if ($e.PSObject.Properties['Response'] -and $e.Response) { $resp = $e.Response; break }
                $e = $e.InnerException
            }
            if (-not $resp) { Fail "сетевой сбой при скачивании: $($_.Exception.Message)" }
            $status = [int]$resp.StatusCode
            if ($status -eq 404) { return $false }   # проверенное отсутствие
            if ($status -lt 300 -or $status -ge 400) { Fail "неожидаемый HTTP-статус $status при скачивании $current" }
            $location = $null
            if ($resp.GetType().Name -eq 'HttpResponseMessage') { $location = $resp.Headers.Location }   # PS7: Uri
            else { $location = $resp.Headers['Location'] }   # PS5.1: string
            if (-not $location) { Fail "редирект $status без Location: $current" }
            $current = [Uri][System.Uri]::new($current, [string]$location)
        }
    }
    if (-not (Test-Path -LiteralPath $OutFile -PathType Leaf)) { Fail 'файл не был скачан' }
    if ((Get-Item -LiteralPath $OutFile).Length -le 0) { Fail 'скачанный файл пуст' }
    return $true
}
function Resolve-Source {
    param([string]$BaseUrlParam, [string]$FromDirParam)
    if ($BaseUrlParam -and $FromDirParam) { Fail '-BaseUrl и -FromDir взаимоисключающие' }
    if ($BaseUrlParam) {
        $trimmed = $BaseUrlParam.Trim().TrimEnd('/', '\')
        if (-not $trimmed) { Fail 'пустой -BaseUrl' }
        if ($trimmed -match '\A(?i:file)://') {
            $u = [Uri]$trimmed
            return @{ kind = 'dir'; base = $u.LocalPath }
        }
        if ($trimmed -match '\A(?i:https?)://') { return @{ kind = 'url'; base = $trimmed } }
        return @{ kind = 'dir'; base = [System.IO.Path]::GetFullPath($trimmed) }   # локальный путь
    }
    if ($FromDirParam) {
        if (-not [System.IO.Path]::IsPathRooted($FromDirParam)) { $FromDirParam = [System.IO.Path]::GetFullPath((Join-Path (Get-Location -PSProvider FileSystem) $FromDirParam)) }
        return @{ kind = 'dir'; base = $FromDirParam }
    }
    return @{ kind = 'api'; base = $null }
}
function Get-AssetFromSource {
    param($Source, [string]$AssetName, [string]$OutFile, [string]$Tag, [string]$ProxyString)
    if ($Source.kind -eq 'api') {
        $assetUrl = Get-ExactAsset $script:Release $AssetName
        if (-not $assetUrl) { return $false }   # точное отсутствие в metadata API
        Assert-AssetDownloadUrl $assetUrl $Tag $AssetName
        return [bool](Get-AssetWithRedirectChecks -Uri $assetUrl -OutFile $OutFile -Mode 'github' -ProxyString $ProxyString)
    }
    if ($Source.kind -eq 'url') {
        $scheme = ([Uri]$Source.base).Scheme.ToLowerInvariant()
        return [bool](Get-AssetWithRedirectChecks -Uri ("{0}/{1}" -f $Source.base, $AssetName) `
            -OutFile $OutFile -Mode 'open' -AllowedSchemes @($scheme) -ProxyString $ProxyString)
    }
    $local = Join-Path $Source.base $AssetName
    if (Test-Path -LiteralPath $local) {
        if (-not (Test-Path -LiteralPath $local -PathType Leaf)) { Fail "путь существует, но не является файлом: $local" }
        try { [System.IO.File]::Copy($local, $OutFile) }
        catch { Fail "не удалось скопировать $AssetName из $($Source.base): $($_.Exception.Message)" }
        return $true
    }
    return $false   # локальное отсутствие — разрешено
}
function Resolve-ExpectedChecksum {
    param($Source, [string]$ArchiveName, [string]$TmpDir, [string]$ProxyString)
    $sumsPath = Join-Path $TmpDir 'SHA256SUMS'
    $hasSums = Get-AssetFromSource $Source 'SHA256SUMS' $sumsPath $script:Tag $ProxyString
    if ($hasSums) { return @{ expected = (Get-HashFromSumsFile $sumsPath $ArchiveName); via = 'SHA256SUMS' } }
    $sidecarPath = Join-Path $TmpDir "$ArchiveName.sha256"
    $hasSidecar = Get-AssetFromSource $Source "$ArchiveName.sha256" $sidecarPath $script:Tag $ProxyString
    if (-not $hasSidecar) { Fail "checksum не найден ни в SHA256SUMS, ни в $ArchiveName.sha256" }
    return @{ expected = (Test-ChecksumFile $sidecarPath $ArchiveName); via = "$ArchiveName.sha256" }
}
function Get-InferredTagFromDir([string]$Dir) {
    $files = @()
    try { $files = @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction Stop) }
    catch { Fail "не удалось прочитать -FromDir '$Dir': $($_.Exception.Message)" }
    $versions = @{}
    foreach ($f in $files) {
        if ($f.Name -match '\Ator-socks5-(?<v>[A-Za-z0-9][A-Za-z0-9._-]*)-x86_64-pc-windows-msvc\.zip\z') {
            $name = $Matches['v']
            if ($name -match '\A(?i:v)(.+)\z') { $name = $Matches[1] }
            $versions[$name] = $true
        }
    }
    $distinct = @($versions.Keys)
    if ($distinct.Count -eq 1) { return "v" + [string]$distinct[0] }
    if ($distinct.Count -eq 0) { Fail "в '$Dir' нет архива tor-socks5-<версия>-x86_64-pc-windows-msvc.zip; укажите -Version" }
    Fail "в '$Dir' несколько версий ($($distinct -join ', ')); укажите -Version"
}
function Write-MarkerFile([string]$MarkerPath, [string]$Tag, [string[]]$LicenseFileNames, [string]$PathAdded, [string]$PathKind) {
    $tmp = "$MarkerPath.tmp-" + [System.Guid]::NewGuid().ToString('N')
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $lines = @($MarkerMagic, "version=$Tag", "binary=$BinName", ("licenses=" + ($LicenseFileNames -join ',')))
        if ($PathAdded) {
            $lines += "path-added=$PathAdded"
            if ($PathKind) { $lines += "path-kind=$PathKind" }
        }
        $bytes = [System.Text.Encoding]::UTF8.GetBytes(($lines -join "`r`n") + "`r`n")
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
    }
    finally { if ($fs) { $fs.Dispose() } }
    return $tmp
}
function Read-MarkerFile([string]$MarkerPath) {
    $raw = [System.IO.File]::ReadAllText($MarkerPath)
    $lines = @($raw -split "`r?`n" | Where-Object { $_ -ne '' })
    if ($lines.Count -lt 1 -or $lines[0] -cne $MarkerMagic) { Fail "marker-файл повреждён или чужой (ожидалась строка '$MarkerMagic'): $MarkerPath" }
    $result = @{ version = ''; licenses = @(); pathAdded = ''; pathKind = '' }
    $binarySeen = $false
    $licensesSeen = $false
    foreach ($line in $lines[1..($lines.Count - 1)]) {
        if ($line -match '\Aversion=(.*)\z') { $result.version = $Matches[1]; continue }
        if ($line -match '\Abinary=(.*)\z') {
            if ($Matches[1] -cne $BinName) { Fail "marker-файл описывает чужой бинарник '$($Matches[1])': $MarkerPath" }
            $binarySeen = $true
            continue
        }
        if ($line -match '\Alicenses=(.*)\z') {
            $licensesSeen = $true
            if ($Matches[1]) {
                foreach ($l in ($Matches[1] -split ',')) {
                    if ($LicenseNames -cnotcontains $l) { Fail "marker-файл содержит неожидаемое имя лицензии '$l': $MarkerPath" }
                    $result.licenses += $l
                }
            }
            continue
        }
        if ($line -match '\Apath-added=(.*)\z') { $result.pathAdded = $Matches[1]; continue }
        if ($line -match '\Apath-kind=(.*)\z') {
            if ($Matches[1] -cnotin @('ExpandString', 'String', 'Absent')) { Fail "marker-файл содержит неожидаемый path-kind '$($Matches[1])': $MarkerPath" }
            $result.pathKind = $Matches[1]
            continue
        }
        Fail "marker-файл содержит неожидаемую строку '$line': $MarkerPath"
    }
    if (-not $binarySeen) { Fail "marker-файл без записи binary=: $MarkerPath" }
    if (-not $licensesSeen) { Fail "marker-файл без записи licenses=: $MarkerPath" }
    if ($result.pathAdded -and -not $result.pathKind) { Fail "marker-файл с path-added= без path-kind=: $MarkerPath" }
    return $result
}
function Get-NormalizedPathSegment([string]$Segment, [bool]$Expand) {
    try { $text = $Segment; if ($Expand) { $text = [System.Environment]::ExpandEnvironmentVariables($text) }
        return [System.IO.Path]::GetFullPath($text).TrimEnd('\', '/').ToLowerInvariant()
    } catch { return $null }   # неразборчивый сегмент никогда не эквивалентен
}
function Get-UserPathState {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
    if (-not $key) { Fail 'не удалось открыть HKCU\Environment' }
    try {
        $kind = $null
        try { $kind = $key.GetValueKind('Path') } catch { }
        $raw = ''
        if ($kind) { $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
        return @{ exists = [bool]$kind; kind = $kind; raw = $raw }
    }
    finally { $key.Dispose() }
}
# Writes the raw user Path value; $Kind 'Delete' removes the value.
function Write-UserPathValue([string]$Raw, [string]$Kind) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if (-not $key) { Fail 'не удалось открыть HKCU\Environment для записи' }
    try {
        if ($Kind -eq 'Delete') { $key.DeleteValue('Path', $false) }
        else { $key.SetValue('Path', $Raw, [Microsoft.Win32.RegistryValueKind]$Kind) }
    }
    finally { $key.Dispose() }
}
function Set-UserPathEntry([string]$DirPath, [bool]$Add, [string]$OwnedSegment, [string]$OwnedKind) {
    $state = Get-UserPathState
    $kindName = if ($state.kind) { [string]$state.kind } else { 'Absent' }
    if ($Add) {
        $norm = Get-NormalizedPathSegment $DirPath $false
        $segments = @($state.raw -split ';')
        foreach ($seg in $segments) {
            if (-not $seg) { continue }
            if ((Get-NormalizedPathSegment $seg $false) -eq $norm) {
                Info 'Каталог уже есть в Path пользователя — изменения не требуются'
                return @{ Added = $false; Kind = $kindName }
            }
            if ($state.kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString -and (Get-NormalizedPathSegment $seg $true) -eq $norm) {
                Info 'Каталог уже есть в Path пользователя (эквивалентная запись) — изменения не требуются'
                return @{ Added = $false; Kind = $kindName }
            }
        }
        $newRaw = if ($state.raw) { "$($state.raw);$DirPath" } else { $DirPath }
        $kind = $state.kind
        if (-not $kind) { $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
        Write-UserPathValue $newRaw ([string]$kind)
        Info 'Каталог добавлен в Path пользователя'
        return @{ Added = $true; Kind = $kindName }
    }
    if (-not $OwnedSegment) { return @{ Added = $false; Kind = $kindName } }
    if (-not $state.exists) { return @{ Added = $false; Kind = $kindName } }   # значения уже нет
    $norm = Get-NormalizedPathSegment $OwnedSegment $false
    $segments = @($state.raw -split ';')
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    foreach ($seg in $segments) {
        if (-not $removed -and $seg -and ((Get-NormalizedPathSegment $seg $false) -eq $norm)) { $removed = $true }
        else { $kept.Add($seg) }
    }
    if (-not $removed) { return @{ Added = $false; Kind = $kindName } }   # нашей записи нет
    $newRaw = ($kept -join ';')
    if ($newRaw) { Write-UserPathValue $newRaw ([string]$state.kind) }
    elseif ($OwnedKind -eq 'ExpandString' -or $OwnedKind -eq 'String') { Write-UserPathValue '' $OwnedKind }
    else { Write-UserPathValue '' 'Delete' }
    return @{ Added = $true; Kind = $kindName }
}
$script:InstallMutex = $null
function Enter-InstallMutex([string]$DirPath) {
    try { $full = [System.IO.Path]::GetFullPath($DirPath).TrimEnd('\', '/').ToLowerInvariant() }
    catch { Fail "некорректный каталог установки: $DirPath ($($_.Exception.Message))" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($full)) }
    finally { $sha.Dispose() }
    $hex = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $mutex = [System.Threading.Mutex]::new($false, "Global\tor-socks5-install-$hex")
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(0) }
        catch [System.Threading.AbandonedMutexException] { $owned = $true }
    }
    catch { $mutex.Dispose(); Fail "не удалось получить mutex установки: $($_.Exception.Message)" }
    if (-not $owned) { $mutex.Dispose(); Fail 'другой экземпляр установщика уже работает с этим каталогом установки' }
    $script:InstallMutex = $mutex
}
function Exit-InstallMutex {
    if ($script:InstallMutex) {
        try { $script:InstallMutex.ReleaseMutex() }
        catch { Write-Warning "Не удалось освободить mutex установки: $($_.Exception.Message)" -WarningAction Continue }
        $script:InstallMutex = $null
    }
}
function Invoke-OldBackupCleanup([string]$DirPath) {
    $pattern = '\A' + [regex]::Escape("$BinName.old.") + '[0-9a-f]{32}\z'
    $files = $null
    try { $files = [System.IO.Directory]::EnumerateFiles($DirPath, "$BinName.old.*") }
    catch { Info "Не удалось перечислить backup-копии в $DirPath ($($_.Exception.Message)) — пропускаю cleanup"; return }
    foreach ($path in $files) {
        $leaf = [System.IO.Path]::GetFileName($path)
        if ($leaf -cnotmatch $pattern) { continue }
        try {
            $item = Get-Item -LiteralPath $path -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { continue }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        }
        catch { continue }
        $stream = $null
        try { $stream = [System.IO.FileStream]::new($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::DeleteOnClose) }
        catch { Info "Backup недоступен для эксклюзивного удаления и оставлен: $leaf ($($_.Exception.Message))"; continue }
        finally { if ($stream) { $stream.Dispose() } }
        Info "Удалён старый backup: $leaf"
    }
}
function New-UniqueSiblingPath([string]$DirPath, [string]$Leaf) {
    return Join-Path $DirPath ("{0}.{1}" -f $Leaf, [System.Guid]::NewGuid().ToString('N'))
}
function Test-ReparseDirectory([string]$DirPath) {
    if (-not (Test-Path -LiteralPath $DirPath -PathType Container)) { return $false }
    try { $item = Get-Item -LiteralPath $DirPath -Force; return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) } catch { return $true }   # не смогли проверить — считаем опасным
}
function Main {
    if ($Help) { Show-Help; return }
    if (-not (Test-IsWindowsHost)) { Fail 'Windows PowerShell на Unix не поддерживается; используйте install.sh' }
    $destDir = Resolve-InstallDir $InstallDir
    if ($destDir -eq '\' -or $destDir -eq '/') { Fail 'некорректный каталог установки' }
    if ($Uninstall) { Invoke-Uninstall $destDir; return }
    $arch = Get-OsArch
    if ($arch -ne 'AMD64') { Fail "неподдерживаемая архитектура: $arch (поддерживается только Windows x86_64)" }
    $source = Resolve-Source $BaseUrl $FromDir
    $script:Tag = ''; $script:Release = $null; $script:ArchiveName = ''
    if ($source.kind -eq 'dir') {
        if ($Version) { $script:Tag = Resolve-VersionTag $Version }
        elseif ($BaseUrl) { Fail '-BaseUrl требует явный -Version (версия не выводится из зеркального каталога)' }
        else { $script:Tag = Get-InferredTagFromDir $source.base }
    }
    elseif ($source.kind -eq 'url') {
        if (-not $Version) { Fail '-BaseUrl требует явный -Version (запрос релиза по кастомному URL не выполняется)' }
        $script:Tag = Resolve-VersionTag $Version
    }
    else {
        if ($Version) { $script:Tag = Resolve-VersionTag $Version; $script:Release = Get-ReleaseObject -Tag $script:Tag -ProxyString $Proxy }
        else { $script:Release = Get-ReleaseObject -Tag '' -ProxyString $Proxy; $script:Tag = [string]$script:Release.tag_name }
    }
    Test-SafeTag $script:Tag
    $script:ArchiveName = "tor-socks5-$script:Tag-$TargetTriple.zip"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tor-socks5-" + [System.Guid]::NewGuid().ToString('N'))
    $tmpCreated = $false; $candidate = $null; $candidateCreated = $false; $candidateStream = $null
    $mutexHeld = $false; $stagedLicensePaths = @{}; $stagedLicenseStreams = @{}
    $exeBackupPath = $null; $markerBackupPath = $null; $markerTmpPath = $null
    $exeMovedToDest = $false; $licenseBackups = @{}; $licenseInstalled = @()
    $pathAddResult = @{ Added = $false; Kind = 'Absent' }; $existingMarker = $null
    $licensesDirCreated = $false
    try {
        New-Item -ItemType Directory -Path $tmpDir | Out-Null
        $tmpCreated = $true
        $archivePath = Join-Path $tmpDir $script:ArchiveName
        $gotArchive = Get-AssetFromSource $source $script:ArchiveName $archivePath $script:Tag $Proxy
        if (-not $gotArchive) { Fail "архив '$($script:ArchiveName)' не найден" }
        $checksum = Resolve-ExpectedChecksum $source $script:ArchiveName $tmpDir $Proxy
        $expected = $checksum.expected
        $actual = Get-LowercaseSha256 $archivePath
        if ($actual -ne $expected) { Fail "SHA256 не совпадает (ожидалось $expected, получено $actual)" }
        if (Test-Path -LiteralPath $destDir -PathType Leaf) { Fail "путь установки существует и не является каталогом: $destDir" }
        if (-not (Test-Path -LiteralPath $destDir -PathType Container)) {
            try { New-Item -ItemType Directory -Path $destDir | Out-Null }
            catch { Fail "не удалось создать каталог установки: $destDir ($($_.Exception.Message))" }
        }
        if (-not (Test-Path -LiteralPath $destDir -PathType Container)) { Fail "каталог установки недоступен: $destDir" }
        $destPath = Join-Path $destDir $BinName
        if (Test-Path -LiteralPath $destPath -PathType Container) { Fail "путь назначения является каталогом: $destPath" }
        $licensesDir = Join-Path $destDir $LicenseDirName
        $markerPath = Join-Path $destDir $MarkerLeaf
        if (Test-Path -LiteralPath $licensesDir -PathType Leaf) { Fail "путь для лицензий существует и не является каталогом: $licensesDir" }
        if (Test-ReparseDirectory $licensesDir) { Fail "каталог лицензий является reparse point — отказ работать с ним: $licensesDir" }
        if (Test-Path -LiteralPath $markerPath -PathType Container) { Fail "путь marker-файла занят каталогом: $markerPath" }
        Enter-InstallMutex $destDir
        $mutexHeld = $true
        if (Test-Path -LiteralPath $markerPath -PathType Leaf) { $existingMarker = Read-MarkerFile $markerPath }
        if ((Test-Path -LiteralPath $licensesDir -PathType Container) -and (-not $existingMarker)) { Fail "каталог лицензий '$licensesDir' создан не этим установщиком (нет marker-файла), отказ работать с ним" }
        $candidate = Join-Path $destDir ("{0}.tmp-{1}" -f $BinName, [System.Guid]::NewGuid().ToString('N'))
        try { $candidateStream = [System.IO.File]::Open($candidate, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None); $candidateCreated = $true }
        catch { Fail "не удалось создать staging-файл: $candidate ($($_.Exception.Message))" }
        if (-not (Test-Path -LiteralPath $licensesDir -PathType Container)) { New-Item -ItemType Directory -Path $licensesDir | Out-Null; $licensesDirCreated = $true }
        foreach ($licenseName in $LicenseNames) {
            $staged = Join-Path $licensesDir ("{0}.tmp-{1}" -f $licenseName, [System.Guid]::NewGuid().ToString('N'))
            try { $stagedLicenseStreams[$licenseName] = [System.IO.File]::Open($staged, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None); $stagedLicensePaths[$licenseName] = $staged }
            catch { Fail "не удалось создать staging-файл лицензии: $staged ($($_.Exception.Message))" }
        }
        Expand-AllowedEntries $archivePath (@{ $BinName = $candidateStream } + $stagedLicenseStreams)
        $candidateStream.Dispose()
        $candidateStream = $null
        foreach ($licenseName in $LicenseNames) {
            if ($stagedLicenseStreams.ContainsKey($licenseName)) { $stagedLicenseStreams[$licenseName].Dispose(); $stagedLicenseStreams.Remove($licenseName) }
        }
        $licenseInZip = @()
        foreach ($licenseName in $LicenseNames) {
            $staged = $stagedLicensePaths[$licenseName]
            if ($staged -and (Test-Path -LiteralPath $staged -PathType Leaf) -and ((Get-Item -LiteralPath $staged).Length -gt 0)) { $licenseInZip += $licenseName }
        }
        try {
            if (Test-Path -LiteralPath $destPath -PathType Leaf) { $exeBackupPath = New-UniqueSiblingPath $destDir "$BinName.old"; [System.IO.File]::Move($destPath, $exeBackupPath) }
            [System.IO.File]::Move($candidate, $destPath); $exeMovedToDest = $true
            $candidateCreated = $false; $candidate = $null
            foreach ($licenseName in $licenseInZip) {
                $final = Join-Path $licensesDir $licenseName
                if ((Test-Path -LiteralPath $final -PathType Leaf) -and (-not ($existingMarker -and ($existingMarker.licenses -ccontains $licenseName)))) { Fail "существует файл лицензии, не записанный в marker-файле, отказ затирать: $final" }
                if (Test-Path -LiteralPath $final -PathType Leaf) { $backup = New-UniqueSiblingPath $licensesDir "$licenseName.old"; [System.IO.File]::Move($final, $backup); $licenseBackups[$licenseName] = $backup }
                [System.IO.File]::Move($stagedLicensePaths[$licenseName], $final)
                $licenseInstalled += $licenseName
            }
            foreach ($licenseName in $LicenseNames) {
                if ($stagedLicensePaths.ContainsKey($licenseName)) { Remove-Item -LiteralPath $stagedLicensePaths[$licenseName] -Force -ErrorAction SilentlyContinue; $stagedLicensePaths.Remove($licenseName) }
            }
            $priorPathAdded = ''; $priorPathKind = ''
            if ($existingMarker) { $priorPathAdded = [string]$existingMarker.pathAdded; $priorPathKind = [string]$existingMarker.pathKind }
            if (-not $NoAddToPath) { $pathAddResult = Set-UserPathEntry $destDir $true '' }
            $markerPathAdded = if ($pathAddResult.Added) { $destDir } else { $priorPathAdded }
            $markerPathKind = if ($pathAddResult.Added) { [string]$pathAddResult.Kind } else { $priorPathKind }
            $markerLicenses = @($licenseInZip)
            if ($existingMarker) {
                foreach ($ownedLicense in $existingMarker.licenses) {
                    if ($markerLicenses -cnotcontains $ownedLicense) { $markerLicenses += $ownedLicense }
                }
            }
            $markerTmpPath = Write-MarkerFile $markerPath $script:Tag $markerLicenses $markerPathAdded $markerPathKind
            if ($existingMarker) { $markerBackupPath = New-UniqueSiblingPath $destDir "$MarkerLeaf.old"; [System.IO.File]::Move($markerPath, $markerBackupPath) }
            [System.IO.File]::Move($markerTmpPath, $markerPath)
            $markerTmpPath = $null
        }
        catch {
            $rollbackErrors = @()
            if ($pathAddResult.Added) {
                try { Set-UserPathEntry $destDir $false $destDir ([string]$pathAddResult.Kind) | Out-Null; $pathAddResult = @{ Added = $false; Kind = 'Absent' } }
                catch { $rollbackErrors += "Path: $($_.Exception.Message)" }
            }
            if ($markerTmpPath -and (Test-Path -LiteralPath $markerTmpPath)) { Remove-Item -LiteralPath $markerTmpPath -Force -ErrorAction SilentlyContinue }
            if ($markerBackupPath -and -not (Test-Path -LiteralPath $markerPath)) {
                try { [System.IO.File]::Move($markerBackupPath, $markerPath); $markerBackupPath = $null } catch { $rollbackErrors += "marker: $($_.Exception.Message)" }
            }
            elseif ($markerBackupPath) {
                try { [System.IO.File]::Delete($markerBackupPath) } catch { }
                $markerBackupPath = $null
            }
            elseif ((-not $existingMarker) -and (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
                try { [System.IO.File]::Delete($markerPath) } catch { $rollbackErrors += "marker: $($_.Exception.Message)" }
            }
            foreach ($licenseName in $licenseInstalled) {
                $final = Join-Path $licensesDir $licenseName
                try { if (Test-Path -LiteralPath $final) { [System.IO.File]::Delete($final) } } catch { $rollbackErrors += "$licenseName`: $($_.Exception.Message)" }
            }
            foreach ($licenseName in @($licenseBackups.Keys)) {
                try { [System.IO.File]::Move($licenseBackups[$licenseName], (Join-Path $licensesDir $licenseName)); $licenseBackups.Remove($licenseName) } catch { $rollbackErrors += "$licenseName`: $($_.Exception.Message)" }
            }
            foreach ($licenseName in @($stagedLicensePaths.Keys)) { Remove-Item -LiteralPath $stagedLicensePaths[$licenseName] -Force -ErrorAction SilentlyContinue }
            if ($exeMovedToDest -and (Test-Path -LiteralPath $destPath -PathType Leaf)) {
                try { [System.IO.File]::Delete($destPath) } catch { $rollbackErrors += "exe: $($_.Exception.Message)" }
            }
            if ($exeBackupPath) {
                if (-not (Test-Path -LiteralPath $destPath)) {
                    try { [System.IO.File]::Move($exeBackupPath, $destPath); $exeBackupPath = $null } catch { $rollbackErrors += "exe backup: $($_.Exception.Message)" }
                }
                else { $rollbackErrors += "exe backup: прежний бинарник не восстановлен: $exeBackupPath" }
            }
            if ($rollbackErrors.Count -gt 0) { Fail ("установка не завершена; при rollback возникли ошибки: " + ($rollbackErrors -join '; ')) }
            Fail "установка не завершена, изменения откачены: $($_.Exception.Message)"
        }
        if ($exeBackupPath) { try { [System.IO.File]::Delete($exeBackupPath) } catch { } }
        if ($markerBackupPath) { try { [System.IO.File]::Delete($markerBackupPath) } catch { } }
        foreach ($licenseName in @($licenseBackups.Keys)) {
            try { [System.IO.File]::Delete($licenseBackups[$licenseName]) } catch { }
        }
        Invoke-OldBackupCleanup $destDir
        Info "Установлено: $destPath (релиз $script:Tag)"
        foreach ($licenseName in $licenseInstalled) { Info "Лицензия: $(Join-Path $licensesDir $licenseName)" }
        Info "Маркер владения установщика: $markerPath"
        Info ('Запуск: & ' + (ConvertTo-PsSingleQuoted $destPath))
        if ($pathAddResult.Added) { Show-PathRefreshInstructions $destDir }
        elseif (-not $NoAddToPath) { Info 'Каталог уже был в Path пользователя.' }
        else { Info 'Если каталог не в PATH — запускайте по полному пути.' }
    }
    finally {
        if ($mutexHeld) { Exit-InstallMutex }
        if ($candidateStream) { $candidateStream.Dispose() }
        foreach ($licenseName in @($stagedLicenseStreams.Keys)) {
            try { $stagedLicenseStreams[$licenseName].Dispose() } catch { }
        }
        if ($candidateCreated -and $candidate -and (Test-Path -LiteralPath $candidate)) { Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue }
        foreach ($licenseName in @($stagedLicensePaths.Keys)) { Remove-Item -LiteralPath $stagedLicensePaths[$licenseName] -Force -ErrorAction SilentlyContinue }
        # a failed first install must not leave a directory the next run would refuse
        if ($licensesDirCreated -and -not (Test-Path -LiteralPath $markerPath)) {
            try { [System.IO.Directory]::Delete($licensesDir) } catch { }
        }
        if ($tmpCreated -and (Test-Path -LiteralPath $tmpDir)) {
            try {
                foreach ($tmpFile in [System.IO.Directory]::EnumerateFiles($tmpDir)) { Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue }
                [System.IO.Directory]::Delete($tmpDir)
            } catch { }
        }
    }
}
function Get-RunExecutableComparisonPath([string]$Path) {
    if ($Path.StartsWith('\\?\UNC\', [StringComparison]::OrdinalIgnoreCase)) {
        $Path = '\\' + $Path.Substring(8)
    }
    elseif ($Path.StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)) {
        $Path = $Path.Substring(4)
    }
    return Get-NormalizedPathSegment $Path $false
}
function Get-RunRegistrationsForBinary([string]$BinaryPath) {
    $target = Get-RunExecutableComparisonPath $BinaryPath
    if (-not $target) { return @() }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run', $false)
    if (-not $key) { return @() }
    try {
        $registrationsFound = @()
        foreach ($name in $key.GetValueNames()) {
            $command = [string]$key.GetValue($name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $quoted = [regex]::Matches($command, '"([^"]*)"')
            if ($quoted.Count -eq 0 -or $quoted[0].Index -ne 0) { continue }
            if ((Get-RunExecutableComparisonPath $quoted[0].Groups[1].Value) -ne $target) { continue }
            $config = ''
            if ($command -match '\A"[^"\r\n]+"(?: "[^"\r\n]*")*\z' -and
                $quoted.Count -ge 3 -and $quoted[1].Groups[1].Value -ceq '--config') {
                $config = $quoted[2].Groups[1].Value
            }
            $registrationsFound += @{ name = [string]$name; config = $config }
        }
        return @($registrationsFound)
    }
    finally { $key.Dispose() }
}
function Assert-NoRunRegistrationsForBinary([string]$BinaryPath) {
    $registrations = @(Get-RunRegistrationsForBinary $BinaryPath)
    if ($registrations.Count -eq 0) { return }
    $guidance = @()
    foreach ($registration in $registrations) {
        if ($registration.config) {
            $command = '& ' + (ConvertTo-PsSingleQuoted $BinaryPath) + ' --config ' + (ConvertTo-PsSingleQuoted $registration.config) + ' disable --now'
            $guidance += "Config: $($registration.config)`r`n  Disable this registration: $command"
        }
        else {
            $guidance += "Could not parse HKCU Run registration '$($registration.name)'; inspect its config manually before uninstall."
        }
    }
    Fail ('Remaining per-user HKCU Run registrations reference this executable; uninstall refused before stop. No registration was changed; disable each with its matching config explicitly before uninstall.' + "`r`n" + ($guidance -join "`r`n"))
}
function Invoke-Uninstall([string]$DestDir) {
    $destPath = Join-Path $DestDir $BinName
    $licensesDir = Join-Path $DestDir $LicenseDirName
    $markerPath = Join-Path $DestDir $MarkerLeaf
    Enter-InstallMutex $DestDir
    try {
        if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
            if (Test-Path -LiteralPath $destPath) { Fail ('найден бинарник без marker-файла установщика — он не помечен как установленный этим установщиком, удаление отклонено: & ' + (ConvertTo-PsSingleQuoted $destPath)) }
            Fail 'нечего удалять: marker-файл установщика не найден'
        }
        $marker = Read-MarkerFile $markerPath
        Assert-NoRunRegistrationsForBinary $destPath
        if (-not (Invoke-BinaryStopSafely $destPath)) { Fail ('не удалось остановить экземпляр (& ' + (ConvertTo-PsSingleQuoted $destPath) + ' stop) — бинарник НЕ удалён; остановите его вручную (& ' + (ConvertTo-PsSingleQuoted $destPath) + ' stop) и повторите -Uninstall') }
        if (Test-ReparseDirectory $licensesDir) { Fail "каталог лицензий является reparse point — отказ работать с ним: $licensesDir" }
        $exeBack = $null
        $pathRemoved = $false
        $pathBefore = $null
        if (Test-Path -LiteralPath $destPath -PathType Leaf) {
            $exeBack = New-UniqueSiblingPath $DestDir "$BinName.old"
            try { [System.IO.File]::Move($destPath, $exeBack) }
            catch { Fail "не удалось переименовать работающий бинарник: $($_.Exception.Message)" }
        }
        try {
            # запись Path убирается ТОЛЬКО после успешной остановки и переноса
            # бинарника — до этого любой сбой её не затрагивает
            if ($marker.pathAdded) {
                try { $pathBefore = Get-UserPathState; $pathRemovalResult = Set-UserPathEntry $DestDir $false $marker.pathAdded $marker.pathKind; $pathRemoved = [bool]$pathRemovalResult.Added }
                catch { Fail "не удалось убрать каталог из Path пользователя, удаление прервано: $($_.Exception.Message)" }
            }
            foreach ($licenseName in $marker.licenses) {
                $final = Join-Path $licensesDir $licenseName
                if (Test-Path -LiteralPath $final -PathType Leaf) { [System.IO.File]::Delete($final) }
            }
            if (Test-Path -LiteralPath $licensesDir -PathType Container) {
                try { [System.IO.Directory]::Delete($licensesDir) }
                catch { Info "Каталог лицензий не пуст или занят, оставлен: $licensesDir" }
            }
            [System.IO.File]::Delete($markerPath)
        }
        catch {
            if ($exeBack -and (Test-Path -LiteralPath $exeBack) -and -not (Test-Path -LiteralPath $destPath)) {
                try { [System.IO.File]::Move($exeBack, $destPath) } catch { }
            }
            if ($pathRemoved) {
                # the previous raw value, so that the entry keeps its position
                try { Write-UserPathValue $pathBefore.raw ([string]$pathBefore.kind) }
                catch { Info "Не удалось восстановить Path пользователя: $($_.Exception.Message)" }
            }
            Fail "удаление не завершено: $($_.Exception.Message)"
        }
        if ($exeBack) { Invoke-OldBackupCleanup $DestDir }
        Info "Удалено: установка в $DestDir (бинарник, лицензии, marker-файл)"
        if ($marker.pathAdded) {
            Info 'Запись каталога в Path пользователя убрана (согласно marker-файлу).'
            Show-PathRemovalInstructions $DestDir
        }
    }
    finally { Exit-InstallMutex }
}
Main
