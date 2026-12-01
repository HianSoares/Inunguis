#Requires -Version 5.1
<#
.SYNOPSIS
    Instalador 1-comando do Inunguis SOAR para Windows (PowerShell).
.DESCRIPTION
    Executa validacoes pre-voo, baixa o repositorio, gera segredos locais
    criptograficos, executa wizard opcional de conectores e sobe toda a stack
    Docker Compose com migracoes automaticas do banco de dados.
.EXAMPLE
    irm https://raw.githubusercontent.com/HianSoares/Inunguis/main/scripts/install.ps1 | iex
#>

function Invoke-InunguisInstaller {
    [CmdletBinding()]
    param()

    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"

    function Write-Ok {
        param([string]$Message)
        Write-Host "[OK]   $Message" -ForegroundColor Green
    }

    function Write-Info {
        param([string]$Message)
        Write-Host "[INFO] $Message" -ForegroundColor Cyan
    }

    function Write-Warn {
        param([string]$Message)
        Write-Host "[WARN] $Message" -ForegroundColor Yellow
    }

    function Write-Err {
        param([string]$Message)
        Write-Host "[ERRO] $Message" -ForegroundColor Red
    }

    function New-RandomHex {
        param([int]$ByteLength = 32)
        $bytes = New-Object byte[] $ByteLength
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($bytes)
        }
        finally {
            $rng.Dispose()
        }
        return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    }

    function Read-SecretPlain {
        param([string]$Prompt)
        $secure = Read-Host -Prompt $Prompt -AsSecureString
        if ($null -eq $secure -or $secure.Length -eq 0) {
            return ""
        }
        $bstr = [System.IntPtr]::Zero
        try {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        finally {
            if ($bstr -ne [System.IntPtr]::Zero) {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }
    }

    function Test-HttpUrl {
        param([string]$Value)
        if ([string]::IsNullOrWhiteSpace($Value)) {
            return $false
        }
        return ($Value.Trim() -match '^https?://[^\s]+$')
    }

    function Test-PortInUse {
        param([int]$Port)
        try {
            if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
                $listeners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
                if ($null -ne $listeners) {
                    return $true
                }
                return $false
            }
        }
        catch {
            # Fallback para TcpListener abaixo
        }

        $tcp = $null
        try {
            $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
            $tcp.Start()
            return $false
        }
        catch {
            return $true
        }
        finally {
            if ($null -ne $tcp) {
                try { $tcp.Stop() } catch {}
            }
        }
    }

    function Set-EnvValue {
        param(
            [string]$Content,
            [string]$Key,
            [string]$Value
        )
        $escapedKey = [System.Text.RegularExpressions.Regex]::Escape($Key)
        $pattern = "(?m)^$escapedKey=.*$"
        $evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
            param($m)
            return "$Key=$Value"
        }
        if ([System.Text.RegularExpressions.Regex]::IsMatch($Content, $pattern)) {
            return [System.Text.RegularExpressions.Regex]::Replace($Content, $pattern, $evaluator)
        }
        $newline = "`n"
        if ($Content.Contains("`r`n")) {
            $newline = "`r`n"
        }
        return ($Content.TrimEnd("`r", "`n") + $newline + "$Key=$Value" + $newline)
    }

    function Get-EnvValue {
        param(
            [string]$Content,
            [string]$Key
        )
        $escapedKey = [System.Text.RegularExpressions.Regex]::Escape($Key)
        $match = [System.Text.RegularExpressions.Regex]::Match($Content, "(?m)^$escapedKey=(.*)$")
        if ($match.Success) {
            return $match.Groups[1].Value.Trim()
        }
        return ""
    }

    function Read-ValidatedUrl {
        param(
            [string]$Label,
            [string]$Example
        )
        $raw = (Read-Host -Prompt "$Label (ex: $Example | ENTER para pular)").Trim()
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return ""
        }
        if (Test-HttpUrl -Value $raw) {
            return $raw.TrimEnd("/")
        }
        Write-Warn "URL invalida (use http:// ou https://). Tente novamente ou pressione ENTER para pular."
        $retry = (Read-Host -Prompt "$Label (ENTER para pular)").Trim()
        if (Test-HttpUrl -Value $retry) {
            return $retry.TrimEnd("/")
        }
        if (-not [string]::IsNullOrWhiteSpace($retry)) {
            Write-Warn "URL invalida novamente; integracao sera pulada."
        }
        return ""
    }

    $repoUrl = "https://github.com/HianSoares/Inunguis.git"
    $zipUrl = "https://github.com/HianSoares/Inunguis/archive/refs/heads/main.zip"
    $pushedLocation = $false

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host "  INUNGUIS SOAR - Instalador Automatizado (Windows)" -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host ""

    try {
        # 1. Validacoes pre-voo
        Write-Info "Verificando pre-requisitos (Docker e portas locais)..."

        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            Write-Err "Docker nao encontrado no PATH."
            Write-Info "Instale o Docker Desktop: https://docs.docker.com/desktop/install/windows-install/"
            return
        }

        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        docker info *> $null
        $dockerInfoExit = $LASTEXITCODE
        $ErrorActionPreference = $prevPref

        if ($dockerInfoExit -ne 0) {
            Write-Err "O daemon do Docker nao esta em execucao."
            Write-Info "Inicie o Docker Desktop, aguarde o status ficar ativo (Running) e execute este comando novamente."
            return
        }
        Write-Ok "Docker Desktop ativo."

        $ErrorActionPreference = "Continue"
        docker compose version *> $null
        $composeExit = $LASTEXITCODE
        $ErrorActionPreference = $prevPref

        if ($composeExit -ne 0) {
            Write-Err "'docker compose' nao esta disponivel. Atualize o Docker Desktop para uma versao com Compose v2."
            return
        }
        Write-Ok "Docker Compose v2 disponivel."

        $busyPorts = @()
        foreach ($port in @(3000, 8000)) {
            if (Test-PortInUse -Port $port) {
                $busyPorts += $port
            }
        }
        if ($busyPorts.Count -gt 0) {
            Write-Warn "Porta(s) ja em uso no host: $($busyPorts -join ', ')."
            $answer = (Read-Host -Prompt "Deseja continuar mesmo assim? (S/n)").Trim()
            if ($answer -match '^(n|N|nao|no)$') {
                Write-Info "Instalacao cancelada pelo usuario."
                return
            }
        }
        else {
            Write-Ok "Portas 3000 e 8000 disponiveis."
        }

        # 2. Download e extracao do repositorio
        $targetDir = $null
        if ((Test-Path ".\docker-compose.yml") -and (Test-Path ".\.env.example")) {
            $targetDir = (Get-Location).Path
            Write-Info "Repositorio Inunguis detectado no diretorio atual: $targetDir"
        }
        elseif (Test-Path ".\Inunguis\docker-compose.yml") {
            $targetDir = (Resolve-Path ".\Inunguis").Path
            Write-Info "Diretorio .\Inunguis ja existe; reutilizando instalacao local."
        }
        else {
            $destPath = Join-Path (Get-Location).Path "Inunguis"
            if (Get-Command git -ErrorAction SilentlyContinue) {
                Write-Info "Clonando repositorio via Git em $destPath..."
                $ErrorActionPreference = "Continue"
                git clone $repoUrl $destPath
                $gitExit = $LASTEXITCODE
                $ErrorActionPreference = $prevPref
                if ($gitExit -ne 0) {
                    Write-Err "Falha ao clonar o repositorio ($repoUrl)."
                    return
                }
                Write-Ok "Repositorio clonado com sucesso."
            }
            else {
                Write-Info "Git nao encontrado; baixando pacote ZIP oficial..."
                $tempZip = Join-Path ([System.IO.Path]::GetTempPath()) ("inunguis-main-" + [System.Guid]::NewGuid().ToString("N") + ".zip")
                $tempExtract = Join-Path ([System.IO.Path]::GetTempPath()) ("inunguis-extract-" + [System.Guid]::NewGuid().ToString("N"))
                try {
                    Invoke-WebRequest -Uri $zipUrl -OutFile $tempZip -UseBasicParsing
                    Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force
                    $extractedRoot = Join-Path $tempExtract "Inunguis-main"
                    if (-not (Test-Path $extractedRoot)) {
                        Write-Err "Estrutura inesperada no arquivo ZIP baixado."
                        return
                    }
                    if (Test-Path $destPath) {
                        Write-Err "O diretorio $destPath ja existe sem docker-compose.yml. Remova ou escolha outro diretorio."
                        return
                    }
                    Move-Item -Path $extractedRoot -Destination $destPath
                    Write-Ok "Codigo baixado e extraido em $destPath."
                }
                finally {
                    if (Test-Path $tempZip) { Remove-Item -Path $tempZip -Force -ErrorAction SilentlyContinue }
                    if (Test-Path $tempExtract) { Remove-Item -Path $tempExtract -Recurse -Force -ErrorAction SilentlyContinue }
                }
            }
            $targetDir = $destPath
        }

        Push-Location $targetDir
        $pushedLocation = $true

        if (-not (Test-Path ".\.env.example")) {
            Write-Err "Arquivo .env.example nao encontrado em $targetDir."
            return
        }

        # 3. Configuracao segura do .env e Wizard opcional
        $envPath = Join-Path $targetDir ".env"
        $shouldConfigureEnv = $true
        $activeModeLabel = ""

        if (Test-Path $envPath) {
            $choice = (Read-Host -Prompt "Arquivo .env ja existe. Deseja manter o atual ou reconfigurar? [M]anter / [R]econfigurar (padrao: M)").Trim()
            if ($choice -notmatch '^(r|R)$') {
                $shouldConfigureEnv = $false
                Write-Info "Mantendo configuracao existente em $envPath."
                $existingEnv = [System.IO.File]::ReadAllText($envPath, [System.Text.Encoding]::UTF8)
                $mockVal = Get-EnvValue -Content $existingEnv -Key "INGESTION_MOCK_MODE"
                if ($mockVal -eq "false") {
                    $activeModeLabel = "Modo Producao (INGESTION_MOCK_MODE=false)"
                }
                else {
                    $activeModeLabel = "Modo Demo / Simulado (INGESTION_MOCK_MODE=true)"
                }
            }
        }

        if ($shouldConfigureEnv) {
            Write-Info "Gerando segredos criptograficos locais (.env)..."
            $envContent = [System.IO.File]::ReadAllText((Resolve-Path ".\.env.example").Path, [System.Text.Encoding]::UTF8)

            $jwtSecret = New-RandomHex -ByteLength 32
            $pgPass = New-RandomHex -ByteLength 24
            $redisPass = New-RandomHex -ByteLength 24

            $envContent = $envContent.Replace("CHANGE_ME_GENERATE_64_HEX_CHARS", $jwtSecret)
            $envContent = $envContent.Replace("CHANGE_ME_LOCAL_POSTGRES_PASSWORD", $pgPass)
            $envContent = $envContent.Replace("CHANGE_ME_LOCAL_REDIS_PASSWORD", $redisPass)

            Write-Ok "Segredos JWT, PostgreSQL e Redis gerados automaticamente."
            Write-Host ""
            Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
            Write-Host " Configuracao Opcional de Conectores SIEM / EDR / XDR" -ForegroundColor White
            Write-Host " Pressione ENTER para pular qualquer integracao que voce nao tenha agora." -ForegroundColor Gray
            Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
            Write-Host ""

            $configuredCount = 0

            # IBM QRadar
            Write-Info "[1/3] IBM QRadar (opcional)"
            $qradarUrl = Read-ValidatedUrl -Label "  QRADAR_BASE_URL" -Example "https://qradar.corp.local"
            if (-not [string]::IsNullOrWhiteSpace($qradarUrl)) {
                $qradarToken = (Read-SecretPlain -Prompt "  QRADAR_SEC_TOKEN (entrada oculta; ENTER para pular QRadar)").Trim()
                if (-not [string]::IsNullOrWhiteSpace($qradarToken)) {
                    $envContent = Set-EnvValue -Content $envContent -Key "QRADAR_BASE_URL" -Value $qradarUrl
                    $envContent = Set-EnvValue -Content $envContent -Key "QRADAR_SEC_TOKEN" -Value $qradarToken
                    $configuredCount++
                    Write-Ok "IBM QRadar configurado."
                }
                else {
                    Write-Warn "Token do QRadar vazio; integracao pulada."
                }
            }

            # Trend Vision One
            Write-Info "[2/3] Trend Vision One (opcional)"
            $trendUrl = Read-ValidatedUrl -Label "  TREND_V1_BASE_URL" -Example "https://api.xdr.trendmicro.com"
            if (-not [string]::IsNullOrWhiteSpace($trendUrl)) {
                $trendToken = (Read-SecretPlain -Prompt "  TREND_V1_API_TOKEN (entrada oculta; ENTER para pular Trend V1)").Trim()
                if (-not [string]::IsNullOrWhiteSpace($trendToken)) {
                    $envContent = Set-EnvValue -Content $envContent -Key "TREND_V1_BASE_URL" -Value $trendUrl
                    $envContent = Set-EnvValue -Content $envContent -Key "TREND_V1_API_TOKEN" -Value $trendToken
                    $configuredCount++
                    Write-Ok "Trend Vision One configurado."
                }
                else {
                    Write-Warn "Token do Trend Vision One vazio; integracao pulada."
                }
            }

            # Wazuh Indexer
            Write-Info "[3/3] Wazuh Indexer / OpenSearch (opcional)"
            $wazuhUrl = Read-ValidatedUrl -Label "  WAZUH_INDEXER_URL" -Example "https://wazuh-indexer.corp.local:9200"
            if (-not [string]::IsNullOrWhiteSpace($wazuhUrl)) {
                $wazuhUser = (Read-Host -Prompt "  WAZUH_INDEXER_USER (ENTER para pular Wazuh)").Trim()
                if (-not [string]::IsNullOrWhiteSpace($wazuhUser)) {
                    $wazuhPass = (Read-SecretPlain -Prompt "  WAZUH_INDEXER_PASSWORD (entrada oculta)").Trim()
                    if (-not [string]::IsNullOrWhiteSpace($wazuhPass)) {
                        $envContent = Set-EnvValue -Content $envContent -Key "WAZUH_INDEXER_URL" -Value $wazuhUrl
                        $envContent = Set-EnvValue -Content $envContent -Key "WAZUH_INDEXER_USER" -Value $wazuhUser
                        $envContent = Set-EnvValue -Content $envContent -Key "WAZUH_INDEXER_PASSWORD" -Value $wazuhPass
                        $configuredCount++
                        Write-Ok "Wazuh Indexer configurado."
                    }
                    else {
                        Write-Warn "Senha do Wazuh vazia; integracao pulada."
                    }
                }
                else {
                    Write-Warn "Usuario do Wazuh vazio; integracao pulada."
                }
            }

            Write-Host ""
            if ($configuredCount -gt 0) {
                $envContent = Set-EnvValue -Content $envContent -Key "INGESTION_MOCK_MODE" -Value "false"
                $activeModeLabel = "Modo Producao ($configuredCount conector(es) ativo(s), INGESTION_MOCK_MODE=false)"
                Write-Ok "Modo producao ativado ($configuredCount integracao(oes) configurada(s))."
            }
            else {
                $envContent = Set-EnvValue -Content $envContent -Key "INGESTION_MOCK_MODE" -Value "true"
                $activeModeLabel = "Modo Demo / Simulado (INGESTION_MOCK_MODE=true)"
                Write-Info "Nenhuma API configurada — iniciando em Modo Demo (dados simulados) para voce testar a plataforma imediatamente."
            }

            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($envPath, $envContent, $utf8NoBom)
            Write-Ok "Arquivo .env gravado com seguranca em $envPath"
        }

        # 4. Build & Startup
        Write-Host ""
        Write-Info "Construindo imagens e iniciando containers (pode levar alguns minutos na primeira vez)..."
        $ErrorActionPreference = "Continue"
        docker compose --profile app up -d --build
        $upExit = $LASTEXITCODE
        $ErrorActionPreference = $prevPref

        if ($upExit -ne 0) {
            Write-Err "Falha ao subir os containers com 'docker compose --profile app up -d --build'."
            Write-Info "Verifique os logs com: docker compose --profile app logs --tail=50"
            return
        }
        Write-Ok "Containers iniciados."

        # 5. Aguardar healthcheck do backend (ate 180s)
        Write-Info "Aguardando healthcheck do servico backend (timeout: 180s)..."
        $timeoutSeconds = 180
        $elapsed = 0
        $backendHealthy = $false

        while ($elapsed -lt $timeoutSeconds) {
            $ErrorActionPreference = "Continue"
            $backendId = (docker compose --profile app ps -q backend 2>$null | Select-Object -First 1)
            $ErrorActionPreference = $prevPref

            $status = "starting"
            if (-not [string]::IsNullOrWhiteSpace($backendId)) {
                $ErrorActionPreference = "Continue"
                $inspectOut = (docker inspect --format "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}" $backendId.Trim() 2>$null)
                $ErrorActionPreference = $prevPref
                if (-not [string]::IsNullOrWhiteSpace($inspectOut)) {
                    $status = $inspectOut.Trim()
                }
            }

            if ($status -eq "healthy") {
                $backendHealthy = $true
                break
            }
            if ($status -eq "unhealthy") {
                Write-Host ""
                Write-Err "Servico backend reportou status 'unhealthy'."
                Write-Info "Execute: docker compose --profile app logs --tail=50 backend"
                return
            }

            Write-Host -NoNewline "."
            Start-Sleep -Seconds 3
            $elapsed += 3
        }
        Write-Host ""

        if (-not $backendHealthy) {
            Write-Err "Timeout ($timeoutSeconds s) aguardando o backend ficar saudavel."
            Write-Info "Execute: docker compose --profile app logs --tail=50 backend"
            return
        }
        Write-Ok "Backend saudavel e pronto."

        # 6. Migracoes Alembic automaticas
        Write-Info "Aplicando migracoes do banco de dados (alembic upgrade head)..."
        $ErrorActionPreference = "Continue"
        docker compose --profile app exec -T backend alembic upgrade head
        $alembicExit = $LASTEXITCODE
        $ErrorActionPreference = $prevPref

        if ($alembicExit -ne 0) {
            Write-Err "Falha ao executar migracoes do Alembic."
            Write-Info "Tente manualmente: docker compose --profile app exec backend alembic upgrade head"
            return
        }
        Write-Ok "Banco de dados migrado com sucesso."

        # 7. Resumo final
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor Green
        Write-Host "  INUNGUIS SOAR instalado e em execucao!" -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor Green
        Write-Host "  Console Web : http://localhost:3000" -ForegroundColor Cyan
        Write-Host "  API / Docs  : http://localhost:8000/docs" -ForegroundColor Cyan
        Write-Host "  Modo Ativo  : $activeModeLabel" -ForegroundColor White
        Write-Host "  Arquivo .env: $envPath" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  Proximo passo util:" -ForegroundColor Gray
        Write-Host "    docker compose --profile app logs -f" -ForegroundColor DarkGray
        Write-Host "============================================================" -ForegroundColor Green
        Write-Host ""
    }
    finally {
        if ($pushedLocation) {
            Pop-Location
        }
    }
}

Invoke-InunguisInstaller
