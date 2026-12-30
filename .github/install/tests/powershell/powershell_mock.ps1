# Wrapper для offline-тестов install.ps1 (не production-код).
#
# Запускается тестами в Windows PowerShell 5.1 (`powershell`) И PowerShell 7
# (`pwsh`). Wrapper ТОЛЬКО определяет mock Invoke-RestMethod / Invoke-WebRequest
# (и, в узких сценариях, Join-Path) в родительском scope, затем ПОЛНОСТЬЮ
# вызывает НАСТОЯЩИЙ install.ps1 через dot-source. Production-функции не
# переписываются: весь алгоритм (выбор ассета, redirects, checksum, zip,
# transaction/cleanup) исполняется реальным скриптом.
#
# Сценарий: JSON (env не используется, путь приходит в -ScenarioPath):
#   release        — объект GitHub API: tag_name/draft/prerelease/assets[]
#   fail_api       — true: Invoke-RestMethod бросает сетевой сбой
#   downloads      — {<полный URL>: {file: путь-с-байтами, redirects: [...]}}
#   redirects[]    — {status: 302, location: "<url>" | null,
#                     shape: "ps51" | "ps7"}; пустой массив = 2xx сразу
#   joinpath_mode  — none | collision | fail-backup | delete-candidate |
#                    temp-collision
#   joinpath_path  — (collision / temp-collision) заранее созданный чужой
#                    файл-коллизия / существующий каталог temp-коллизии
#   status404[]     — URL, на который Invoke-WebRequest бросает 404 (та же
#                     ps51-форма Response, что у redirect'ов, но БЕЗ Location):
#                     проверенный absence -> install.ps1 возвращает $false
#   stop_behavior   — mock-Start-Process uninstall behavior. install.ps1 runs
#                     "<exe> stop":
#                     absent or "exit0" — process stub, exit code 0 (default);
#                     "reject" — запуск выбрасывает исключение
#                     (ГЕНУИННЫЙ сбой запуска: неисполняемый файл и т.п. —
#                     удаление ПРЕРЫВАЕТСЯ, бинарник сохраняется);
#                     "legacy" — процесс-заглушка, код 2 (модель legacy-
#                     бинарника без подкоманды "stop": удаление продолжается);
#                     "exit-nonzero" — заглушка с кодом 3 (ГЕНУИННЫЙ сбой
#                     остановки, удаление прерывается, бинарник сохраняется);
#                     "timeout" — WaitForExit возвращает false, Kill()
#                     разрешён (заглушка; ГЕНУИННЫЙ сбой, удаление прерывается).
#                     "destructive-disable-default" — if disable --now is
#                     invoked, actually remove from run_store the registration
#                     whose config matches destructive_default_config.
#   destructive_default_config — config identity targeted by the destructive
#                     disable mock; a foreign executable's registration for
#                     that config must survive uninstall's stop.
#   registry_store  — путь JSON-файла fake-хранилища HKCU\Environment\Path
#                     (тестовая temp-область); ЕСЛИ СЦЕНАРИЙ ЕГО НЕ ЗАДАЁТ,
#                     wrapper использует хранилище по умолчанию
#                     '<ScenarioPath>.default-pathstore.json' — реестр не
#                     затрагивается в любом случае. Wrapper ЗАМЕНЯЕТ ТОЧНЫЕ
#                     registry-обращения в загруженном исходнике install.ps1
#                     на fake-объект этого хранилища; реальный реестр не
#                     читается и не пишется никогда (даже в CI).
#   run_store      — JSON object of isolated HKCU Run value names to REG_SZ text.
#   log            — путь JSONL-журнала фактических вызовов mock'ов.
#                     Реальный процесс НИКОГДА не запускается.
#
# Параметры установщика (-Version/-Proxy/-FromDir/-Quiet/-Help/-AddToPath/
# -NoAddToPath/-Uninstall) пробрасываются в install.ps1 БЕЗ изменений; -Proxy дополнительно
# фиксируется в журнале mock'ов для проверки проксирования запросов.

param(
    [Parameter(Mandatory = $true)][string]$ScenarioPath,
    [Parameter(Mandatory = $true)][string]$ScriptPath,
    # Пустая строка = установить через LOCALAPPDATA по умолчанию
    [string]$InstallDir,
    # Проброс в install.ps1
    [string]$Version,
    [string]$Proxy,
    [string]$FromDir,
    [string]$BaseUrl,
    [switch]$Quiet,
    [switch]$Help,
    [switch]$AddToPath,
    [switch]$NoAddToPath,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Кириллица Write-Host при перенаправленном stdout (PS 5.1 по умолчанию — OEM):
# тесты читают stdout как UTF-8
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

# PS 5.1: сборка System.Net.Http может быть не загружена
try { $null = [System.Net.Http.HttpResponseMessage] }
catch { Add-Type -AssemblyName System.Net.Http }

$Scen = Get-Content -LiteralPath $ScenarioPath -Raw -Encoding UTF8 | ConvertFrom-Json
$LogPath = $Scen.log

function Write-MockLog {
    param([hashtable]$Entry)
    Add-Content -LiteralPath $LogPath `
        -Value ($Entry | ConvertTo-Json -Compress) -Encoding UTF8
}

function Invoke-RestMethod {
    param($Uri, $Method, $TimeoutSec, $MaximumRedirection, $Headers, $Proxy)
    Write-MockLog @{
        fn = 'Invoke-RestMethod'; uri = [string]$Uri
        maximumRedirection = $MaximumRedirection
        proxy = [string]$Proxy
    }
    if ($Scen.fail_api) {
        throw [System.Exception]::new('mock: сбой сети GitHub API')
    }
    # Возвращаем объект ровно той формы, что парсит install.ps1
    return $Scen.release
}

function New-RedirectException {
    param([object]$Hop)
    if ($Hop.shape -eq 'ps7') {
        # PS7-форма: настоящий HttpResponseMessage, Location в Headers
        $resp = [System.Net.Http.HttpResponseMessage]::new(
            [System.Net.HttpStatusCode]::Found)
        if ($Hop.location) {
            $resp.Headers.Location = [System.Uri]$Hop.location
        }
    }
    else {
        # PS5.1-форма: HttpWebResponse-подобный объект с Headers-индексатором
        $headers = @{ }
        if ($Hop.location) { $headers['Location'] = [string]$Hop.location }
        $resp = [pscustomobject]@{ StatusCode = [int]$Hop.status; Headers = $headers }
    }
    $inner = [System.Exception]::new('mock: 3xx redirect')
    $inner | Add-Member -NotePropertyName Response -NotePropertyValue $resp
    # Внешнее исключение БЕЗ Response: проверяет обход цепочки InnerException
    return [System.Exception]::new('mock: iwr wrapper', $inner)
}

function Invoke-WebRequest {
    param($Uri, $MaximumRedirection, [switch]$UseBasicParsing, $TimeoutSec,
          $Headers, $OutFile, $Proxy)
    $url = [string]$Uri
    Write-MockLog @{
        fn = 'Invoke-WebRequest'; uri = $url; outFile = [string]$OutFile
        maximumRedirection = $MaximumRedirection
        proxy = [string]$Proxy
    }
    if ($Scen.PSObject.Properties['status404'] -and ($Scen.status404 -contains $url)) {
        # ps51-форма: Response-carrying исключение, обёрнутое во внешнее БЕЗ
        # Response (как у redirect'ов), но с StatusCode=404 и без Location
        $resp = [pscustomobject]@{ StatusCode = 404; Headers = @{ } }
        $inner = [System.Exception]::new('mock: 404 not found')
        $inner | Add-Member -NotePropertyName Response -NotePropertyValue $resp
        throw [System.Exception]::new('mock: iwr wrapper', $inner)
    }
    $downloads = $Scen.downloads
    $plan = $null
    if ($downloads) {
        $plan = $downloads.PSObject.Properties[$url].Value
    }
    if (-not $plan) {
        throw [System.Exception]::new("mock: необработанный download URL: $url")
    }
    $chain = @($plan.redirects)
    if ($chain.Count -gt 0) {
        throw (New-RedirectException $chain[0])
    }
    [System.IO.File]::WriteAllBytes($OutFile,
        [System.IO.File]::ReadAllBytes($plan.file))
}

# Узкий mock Join-Path ТОЛЬКО для генерации `.tmp-`/`.old.` имён: все прочие
# вызовы делегируются настоящему cmdlet (module-qualified call).
$script:CandidatePath = $null
if ($Scen.joinpath_mode -and $Scen.joinpath_mode -ne 'none') {
    function Join-Path {
        param($Path, $ChildPath)
        if ($ChildPath -like 'tor-socks5.exe.tmp-*') {
            if ($Scen.joinpath_mode -eq 'collision') {
                return [string]$Scen.joinpath_path
            }
            if ($Scen.joinpath_mode -eq 'delete-candidate') {
                $script:CandidatePath =
                    Microsoft.PowerShell.Management\Join-Path @PSBoundParameters
                return $script:CandidatePath
            }
        }
        if ($ChildPath -like 'tor-socks5.exe.old.*') {
            if ($Scen.joinpath_mode -eq 'delete-candidate') {
                # Удаляем candidate НЕПОСРЕДСТВОМНО перед final move
                if ($script:CandidatePath -and
                    (Test-Path -LiteralPath $script:CandidatePath)) {
                    Remove-Item -LiteralPath $script:CandidatePath -Force
                }
            }
            if ($Scen.joinpath_mode -eq 'fail-backup') {
                # Путь в несуществующем подкаталоге: File.Move старого exe
                # в backup упадёт — реальная rollback-логика получает сбой
                return [System.IO.Path]::Combine(
                    [string]$Path, 'no-such-subdir-for-backup', [string]$ChildPath)
            }
        }
        # temp-collision: НАСТОЯЩАЯ коллизия temp-каталога установщика
        # (child 'tor-socks5-<GUID>'): Join-Path возвращает УЖЕ СУЩЕСТВУЮЩИЙ
        # чужой каталог, поэтому настоящий New-Item -ItemType Directory без
        # -Force обязан отказаться (tmpCreated остаётся $false — finally
        # не трогает чужое содержимое). Ветка ПОСЛЕ exe-паттернов: их
        # режимы обрабатываются выше как раньше.
        if ($Scen.joinpath_mode -eq 'temp-collision' -and
            $ChildPath -like 'tor-socks5-*' -and
            $ChildPath -notlike 'tor-socks5.exe.*') {
            return [string]$Scen.joinpath_path
        }
        Microsoft.PowerShell.Management\Join-Path @PSBoundParameters
    }
}

function Remove-FakeDefaultRunRegistration([string]$ConfigIdentity) {
    $storeProp = $Scen.PSObject.Properties['run_store']
    $storePath = if ($storeProp -and [string]$storeProp.Value) {
        [string]$storeProp.Value
    } else { $ScenarioPath + '.default-runstore.json' }
    if (-not [System.IO.File]::Exists($storePath)) { return }
    $values = [System.IO.File]::ReadAllText($storePath) | ConvertFrom-Json
    $removed = $false
    foreach ($prop in @($values.PSObject.Properties)) {
        $command = [string]$prop.Value
        $quoted = [regex]::Matches($command, '"([^"]*)"')
        if ($quoted.Count -ge 3 -and $quoted[1].Groups[1].Value -ceq '--config' -and
            [String]::Equals($quoted[2].Groups[1].Value, $ConfigIdentity,
                [StringComparison]::OrdinalIgnoreCase)) {
            $values.PSObject.Properties.Remove($prop.Name)
            $removed = $true
        }
    }
    if ($removed) {
        [System.IO.File]::WriteAllText($storePath, ($values | ConvertTo-Json -Compress))
        Write-MockLog @{ fn = 'MockRemoveDefaultRunRegistration'; config = $ConfigIdentity }
    }
}

class MockStopProcess {
    hidden [int]$code
    hidden [bool]$exitNow
    [int]$ExitCode = 0
    MockStopProcess([int]$c, [bool]$exit) { $this.code = $c; $this.exitNow = $exit; $this.ExitCode = $c }
    [bool] WaitForExit([int]$milliseconds) { return $this.exitNow }
    [void] Kill() { }
    [void] Dispose() { }
}
function Start-Process {
    param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru, $WindowStyle)
    $argStrings = @($ArgumentList | ForEach-Object { [string]$_ })
    Write-MockLog @{ fn = 'Start-Process'; filePath = [string]$FilePath; argumentList = $argStrings }
    $behavior = 'exit0'   # поведение по умолчанию: сервис остановлен, код 0
    if ($Scen.PSObject.Properties['stop_behavior'] -and [string]$Scen.stop_behavior) { $behavior = [string]$Scen.stop_behavior }
    if ($behavior -eq 'destructive-disable-default' -and
        $argStrings.Count -eq 2 -and $argStrings[0] -ceq 'disable' -and
        $argStrings[1] -ceq '--now') {
        Remove-FakeDefaultRunRegistration ([string]$Scen.destructive_default_config)
    }
    switch ($behavior) {
        'exit0' { return [MockStopProcess]::new(0, $true) }
        'destructive-disable-default' { return [MockStopProcess]::new(0, $true) }
        'legacy' { return [MockStopProcess]::new(2, $true) }
        'exit-nonzero' { return [MockStopProcess]::new(3, $true) }
        'timeout' { return [MockStopProcess]::new(0, $false) }
        default { throw [System.Exception]::new('mock: отказ запуска бинарника (stop_behavior=reject — ГЕНУИННЫЙ сбой запуска)') }
    }
}

class FakeRunKey {
    hidden [string]$storePath
    FakeRunKey([string]$p) { $this.storePath = $p }
    hidden [object] Load() {
        if (-not [System.IO.File]::Exists($this.storePath)) { return [pscustomobject]@{} }
        return [System.IO.File]::ReadAllText($this.storePath) | ConvertFrom-Json
    }
    [string[]] GetValueNames() {
        $st = $this.Load()
        if ($null -eq $st -or @($st.PSObject.Properties).Count -eq 0) { return [string[]]@() }
        return [string[]]@($st.PSObject.Properties | ForEach-Object { [string]$_.Name })
    }
    [object] GetValue([string]$name, [object]$defaultValue, [object]$options) {
        $st = $this.Load()
        $prop = $st.PSObject.Properties[$name]
        if (-not $prop) { return $defaultValue }
        return $prop.Value
    }
    [void] Dispose() { }
}
function Get-FakeRunKey {
    $prop = $Scen.PSObject.Properties['run_store']
    if ($prop -and [string]$prop.Value) { return [FakeRunKey]::new([string]$prop.Value) }
    return [FakeRunKey]::new($ScenarioPath + '.default-runstore.json')
}

# --- Fake HKCU\Environment\Path (замена registry-обращений в install.ps1) ---
#
# Точные registry-обращения установщика — Environment Path read/write и
# HKCU Run read. Они заменяются на fake-объекты; все JSON-файлы живут в temp.
# Get-FakeEnvKey использует scenario registry_store: {exists, kind, raw}.
# Get-FakeRunKey использует scenario run_store: {valueName: REG_SZ commandLine}.
class FakeEnvKey {
    hidden [string]$storePath
    hidden [bool]$writable
    FakeEnvKey([string]$p, [bool]$w) { $this.storePath = $p; $this.writable = $w }
    hidden [object] Load() {
        if (-not [System.IO.File]::Exists($this.storePath)) {
            return [pscustomobject]@{ exists = $false; kind = ''; raw = '' }
        }
        return [System.IO.File]::ReadAllText($this.storePath) | ConvertFrom-Json
    }
    hidden [void] Save([object]$st) {
        [System.IO.File]::WriteAllText($this.storePath,
            ($st | ConvertTo-Json -Compress))
    }
    hidden [void] RequireWritable() {
        if (-not $this.writable) {
            throw [System.Exception]::new('mock: fake-ключ открыт только для чтения')
        }
    }
    [object] GetValueKind([string]$name) {
        if ($name -ne 'Path') { throw [System.Exception]::new("mock: нет значения $name") }
        $st = $this.Load()
        if (-not $st.exists) { throw [System.Exception]::new('mock: значение Path отсутствует') }
        return [Microsoft.Win32.RegistryValueKind]$st.kind
    }
    [object] GetValue([string]$name, [object]$defaultValue, [object]$options) {
        if ($name -ne 'Path') { return $defaultValue }
        $st = $this.Load()
        if (-not $st.exists) { return $defaultValue }
        return [string]$st.raw
    }
    [void] SetValue([string]$name, [string]$value, [Microsoft.Win32.RegistryValueKind]$kind) {
        $this.RequireWritable()
        $this.Save([pscustomobject]@{ exists = $true; kind = [string]$kind; raw = $value })
    }
    [void] DeleteValue([string]$name, [bool]$throwIfMissing) {
        $this.RequireWritable()
        $this.Save([pscustomobject]@{ exists = $false; kind = ''; raw = '' })
    }
    [void] Dispose() { }
}

function Get-FakeEnvKey([bool]$writable) {
    $prop = $Scen.PSObject.Properties['registry_store']
    if ($prop -and [string]$prop.Value) {
        return [FakeEnvKey]::new([string]$prop.Value, $writable)
    }
    # сценарий не задаёт registry_store: fake-хранилище ПО УМОЛЧАНИЮ рядом
    # со scenario-файлом (temp-область теста) — реальный реестр не затрагивается
    return [FakeEnvKey]::new($ScenarioPath + '.default-pathstore.json', $writable)
}

try {
    # НАСТОЯЩИЙ установщик, без копий и переопределений его функций;
    # параметры пробрасываются только если реально переданы wrapper'у
    $installerArgs = @{ InstallDir = $InstallDir }
    foreach ($k in 'Version', 'Proxy', 'FromDir', 'BaseUrl') {
        if ($PSBoundParameters.ContainsKey($k)) {
            $installerArgs[$k] = [string]$PSBoundParameters[$k]
        }
    }
    foreach ($k in 'Quiet', 'Help', 'AddToPath', 'NoAddToPath', 'Uninstall') {
        if ($PSBoundParameters.ContainsKey($k)) { $installerArgs[$k] = $true }
    }
    # Fake-реестр вместо настоящего HKCU: ТОЧНЫЕ registry-выражения заменяются
    # в исходнике установщика на fake-хранилище из temp-области теста.
    $src = [System.IO.File]::ReadAllText($ScriptPath)
    $readExpr = '[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(''Environment'', $false)'
    $writeExpr = '[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(''Environment'', $true)'
    $runExpr = '[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(''Software\Microsoft\Windows\CurrentVersion\Run'', $false)'
    if (-not $src.Contains($readExpr) -or
        ([regex]::Matches($src, [regex]::Escape($writeExpr))).Count -ne 1 -or
        ([regex]::Matches($src, [regex]::Escape($runExpr))).Count -ne 1) {
        throw [System.Exception]::new('mock: точные registry-обращения install.ps1 не найдены — установка wrapper''а сломана')
    }
    $src = $src.Replace($readExpr, 'Get-FakeEnvKey $false')
    $src = $src.Replace($writeExpr, 'Get-FakeEnvKey $true')
    $src = $src.Replace($runExpr, 'Get-FakeRunKey')
    $fakeSites = [regex]::Matches($src, 'Get-FakeEnvKey').Count
    if ($fakeSites -ne 2 -or ([regex]::Matches($src, 'Get-FakeRunKey')).Count -ne 1) {
        throw [System.Exception]::new('mock: замена registry-обращений не удалась')
    }
    . ([scriptblock]::Create($src)) @installerArgs
}
catch {
    Write-Output ("FAILED: " + $_.Exception.Message)
    exit 1
}
exit 0
