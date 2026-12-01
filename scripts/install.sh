#!/usr/bin/env bash
set -euo pipefail

# Instalador 1-comando do Inunguis SOAR para Linux / macOS
# Uso: curl -fsSL https://raw.githubusercontent.com/HianSoares/Inunguis/main/scripts/install.sh | bash

main() {
    local repo_url="https://github.com/HianSoares/Inunguis.git"
    local zip_url="https://github.com/HianSoares/Inunguis/archive/refs/heads/main.zip"
    local has_tty=0
    if (: </dev/tty) 2>/dev/null; then
        has_tty=1
    fi

    local c_reset="" c_green="" c_cyan="" c_yellow="" c_red="" c_gray="" c_bold=""
    if [ -t 1 ] || [ "$has_tty" -eq 1 ]; then
        c_reset=$'\033[0m'
        c_green=$'\033[0;32m'
        c_cyan=$'\033[0;36m'
        c_yellow=$'\033[0;33m'
        c_red=$'\033[0;31m'
        c_gray=$'\033[0;90m'
        c_bold=$'\033[1m'
    fi

    ok()   { printf '%s[OK]%s   %s\n' "$c_green" "$c_reset" "$1"; }
    info() { printf '%s[INFO]%s %s\n' "$c_cyan" "$c_reset" "$1"; }
    warn() { printf '%s[WARN]%s %s\n' "$c_yellow" "$c_reset" "$1"; }
    err()  { printf '%s[ERRO]%s %s\n' "$c_red" "$c_reset" "$1" >&2; }

    read_tty() {
        local prompt_text="$1"
        local out_var="$2"
        local input_val=""
        if [ "$has_tty" -eq 1 ]; then
            printf '%s' "$prompt_text" >/dev/tty
            IFS= read -r input_val </dev/tty || input_val=""
        fi
        printf -v "$out_var" '%s' "$input_val"
    }

    read_secret_tty() {
        local prompt_text="$1"
        local out_var="$2"
        local input_val=""
        if [ "$has_tty" -eq 1 ]; then
            printf '%s' "$prompt_text" >/dev/tty
            IFS= read -rs input_val </dev/tty || input_val=""
            printf '\n' >/dev/tty
        fi
        printf -v "$out_var" '%s' "$input_val"
    }

    trim_str() {
        local s="$1"
        s="${s#"${s%%[![:space:]]*}"}"
        s="${s%"${s##*[![:space:]]}"}"
        printf '%s' "$s"
    }

    is_http_url() {
        local val
        val="$(trim_str "$1")"
        [[ "$val" =~ ^https?://[^[:space:]]+$ ]]
    }

    read_validated_url() {
        local label="$1"
        local example="$2"
        local out_var="$3"
        local raw="" retry=""

        read_tty "  ${label} (ex: ${example} | ENTER para pular): " raw
        raw="$(trim_str "$raw")"
        if [ -z "$raw" ]; then
            printf -v "$out_var" ''
            return 0
        fi
        if is_http_url "$raw"; then
            printf -v "$out_var" '%s' "${raw%/}"
            return 0
        fi

        warn "URL invalida (use http:// ou https://). Tente novamente ou pressione ENTER para pular."
        read_tty "  ${label} (ENTER para pular): " retry
        retry="$(trim_str "$retry")"
        if is_http_url "$retry"; then
            printf -v "$out_var" '%s' "${retry%/}"
            return 0
        fi
        if [ -n "$retry" ]; then
            warn "URL invalida novamente; integracao sera pulada."
        fi
        printf -v "$out_var" ''
    }

    gen_hex() {
        local bytes="${1:-32}"
        if command -v openssl >/dev/null 2>&1; then
            openssl rand -hex "$bytes"
            return 0
        fi
        if [ -r /dev/urandom ]; then
            dd if=/dev/urandom bs=1 count="$bytes" 2>/dev/null | od -An -tx1 | tr -d ' \n'
            printf '\n'
            return 0
        fi
        err "Nao foi possivel gerar segredos criptograficos (openssl e /dev/urandom indisponiveis)."
        return 1
    }

    is_port_in_use() {
        local port="$1"
        if command -v ss >/dev/null 2>&1; then
            ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${port}$" && return 0 || return 1
        elif command -v lsof >/dev/null 2>&1; then
            lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 && return 0 || return 1
        elif command -v netstat >/dev/null 2>&1; then
            netstat -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]${port}$" && return 0 || return 1
        fi
        return 1
    }

    replace_literal_in_file() {
        local file_path="$1"
        local old_text="$2"
        local new_text="$3"
        local tmp_file
        tmp_file="$(mktemp)"
        OLD_LIT="$old_text" NEW_LIT="$new_text" awk '
            BEGIN {
                old = ENVIRON["OLD_LIT"]
                rep = ENVIRON["NEW_LIT"]
                old_len = length(old)
            }
            {
                line = $0
                out = ""
                while (old_len > 0 && (idx = index(line, old)) > 0) {
                    out = out substr(line, 1, idx - 1) rep
                    line = substr(line, idx + old_len)
                }
                print out line
            }
        ' "$file_path" > "$tmp_file"
        mv "$tmp_file" "$file_path"
    }

    set_env_var() {
        local file_path="$1"
        local key="$2"
        local val="$3"
        local tmp_file
        tmp_file="$(mktemp)"
        KEY_NAME="$key" KEY_VAL="$val" awk '
            BEGIN {
                k = ENVIRON["KEY_NAME"]
                v = ENVIRON["KEY_VAL"]
                prefix = k "="
                found = 0
            }
            index($0, prefix) == 1 {
                print prefix v
                found = 1
                next
            }
            { print }
            END {
                if (!found) {
                    print prefix v
                }
            }
        ' "$file_path" > "$tmp_file"
        mv "$tmp_file" "$file_path"
    }

    get_env_var() {
        local file_path="$1"
        local key="$2"
        KEY_NAME="$key" awk '
            BEGIN { prefix = ENVIRON["KEY_NAME"] "=" }
            index($0, prefix) == 1 {
                print substr($0, length(prefix) + 1)
                exit
            }
        ' "$file_path"
    }

    printf '\n'
    printf '%s============================================================%s\n' "$c_cyan" "$c_reset"
    printf '%s  INUNGUIS SOAR - Instalador Automatizado (Linux/macOS)%s\n' "$c_bold" "$c_reset"
    printf '%s============================================================%s\n' "$c_cyan" "$c_reset"
    printf '\n'

    # 1. Validacoes pre-voo
    info "Verificando pre-requisitos (Docker e portas locais)..."

    if ! command -v docker >/dev/null 2>&1; then
        err "Docker nao encontrado no PATH."
        info "Instale o Docker Engine / Docker Desktop: https://docs.docker.com/get-docker/"
        return 1
    fi

    if ! docker info >/dev/null 2>&1; then
        err "O daemon do Docker nao esta em execucao ou sem permissao."
        info "Inicie o servico Docker (ex: 'sudo systemctl start docker' ou abra o Docker Desktop) e tente novamente."
        return 1
    fi
    ok "Docker ativo."

    if ! docker compose version >/dev/null 2>&1; then
        err "'docker compose' nao esta disponivel. Instale o plugin Docker Compose v2."
        return 1
    fi
    ok "Docker Compose v2 disponivel."

    local busy_ports=()
    local p
    for p in 3000 8000; do
        if is_port_in_use "$p"; then
            busy_ports+=("$p")
        fi
    done

    if [ "${#busy_ports[@]}" -gt 0 ]; then
        warn "Porta(s) ja em uso no host: ${busy_ports[*]}."
        if [ "$has_tty" -eq 1 ]; then
            local cont=""
            read_tty "Deseja continuar mesmo assim? (S/n): " cont
            cont="$(trim_str "$cont")"
            if [[ "$cont" =~ ^([nN]|nao|no)$ ]]; then
                info "Instalacao cancelada pelo usuario."
                return 0
            fi
        fi
    else
        ok "Portas 3000 e 8000 disponiveis."
    fi

    # 2. Download e extracao do repositorio
    local target_dir=""
    if [ -f "./docker-compose.yml" ] && [ -f "./.env.example" ]; then
        target_dir="$(pwd)"
        info "Repositorio Inunguis detectado no diretorio atual: $target_dir"
    elif [ -f "./Inunguis/docker-compose.yml" ]; then
        target_dir="$(cd ./Inunguis && pwd)"
        info "Diretorio ./Inunguis ja existe; reutilizando instalacao local."
    else
        local dest_path
        dest_path="$(pwd)/Inunguis"
        if command -v git >/dev/null 2>&1; then
            info "Clonando repositorio via Git em $dest_path..."
            git clone "$repo_url" "$dest_path"
            ok "Repositorio clonado com sucesso."
        else
            info "Git nao encontrado; baixando pacote ZIP oficial..."
            if ! command -v curl >/dev/null 2>&1 || ! command -v unzip >/dev/null 2>&1; then
                err "Necessario 'git' ou ('curl' + 'unzip') para baixar o repositorio."
                return 1
            fi
            local tmp_zip tmp_dir
            tmp_zip="$(mktemp /tmp/inunguis-main-XXXXXX.zip)"
            tmp_dir="$(mktemp -d /tmp/inunguis-extract-XXXXXX)"
            trap 'rm -rf "$tmp_zip" "$tmp_dir"' RETURN
            curl -fsSL "$zip_url" -o "$tmp_zip"
            unzip -q "$tmp_zip" -d "$tmp_dir"
            if [ ! -d "$tmp_dir/Inunguis-main" ]; then
                err "Estrutura inesperada no arquivo ZIP baixado."
                return 1
            fi
            if [ -e "$dest_path" ]; then
                err "O diretorio $dest_path ja existe sem docker-compose.yml."
                return 1
            fi
            mv "$tmp_dir/Inunguis-main" "$dest_path"
            rm -rf "$tmp_zip" "$tmp_dir"
            trap - RETURN
            ok "Codigo baixado e extraido em $dest_path."
        fi
        target_dir="$dest_path"
    fi

    cd "$target_dir"

    if [ ! -f "./.env.example" ]; then
        err "Arquivo .env.example nao encontrado em $target_dir."
        return 1
    fi

    # 3. Configuracao segura do .env e Wizard opcional
    local env_path="$target_dir/.env"
    local should_configure=1
    local active_mode_label=""

    if [ -f "$env_path" ]; then
        if [ "$has_tty" -eq 1 ]; then
            local env_choice=""
            read_tty "Arquivo .env ja existe. Deseja manter o atual ou reconfigurar? [M]anter / [R]econfigurar (padrao: M): " env_choice
            env_choice="$(trim_str "$env_choice")"
            if [[ ! "$env_choice" =~ ^[rR]$ ]]; then
                should_configure=0
            fi
        else
            should_configure=0
        fi

        if [ "$should_configure" -eq 0 ]; then
            info "Mantendo configuracao existente em $env_path."
            local current_mock
            current_mock="$(trim_str "$(get_env_var "$env_path" "INGESTION_MOCK_MODE")")"
            if [ "$current_mock" = "false" ]; then
                active_mode_label="Modo Producao (INGESTION_MOCK_MODE=false)"
            else
                active_mode_label="Modo Demo / Simulado (INGESTION_MOCK_MODE=true)"
            fi
        fi
    fi

    if [ "$should_configure" -eq 1 ]; then
        info "Gerando segredos criptograficos locais (.env)..."
        cp ./.env.example "$env_path"

        local jwt_secret pg_pass redis_pass
        jwt_secret="$(gen_hex 32)"
        pg_pass="$(gen_hex 24)"
        redis_pass="$(gen_hex 24)"

        replace_literal_in_file "$env_path" "CHANGE_ME_GENERATE_64_HEX_CHARS" "$jwt_secret"
        replace_literal_in_file "$env_path" "CHANGE_ME_LOCAL_POSTGRES_PASSWORD" "$pg_pass"
        replace_literal_in_file "$env_path" "CHANGE_ME_LOCAL_REDIS_PASSWORD" "$redis_pass"
        ok "Segredos JWT, PostgreSQL e Redis gerados automaticamente."

        local configured_count=0

        if [ "$has_tty" -eq 1 ]; then
            printf '\n'
            printf '%s------------------------------------------------------------%s\n' "$c_gray" "$c_reset"
            printf '%s Configuracao Opcional de Conectores SIEM / EDR / XDR%s\n' "$c_bold" "$c_reset"
            printf ' Pressione ENTER para pular qualquer integracao que voce nao tenha agora.\n'
            printf '%s------------------------------------------------------------%s\n' "$c_gray" "$c_reset"
            printf '\n'

            # 1) IBM QRadar
            info "[1/3] IBM QRadar (opcional)"
            local qradar_url="" qradar_token=""
            read_validated_url "QRADAR_BASE_URL" "https://qradar.corp.local" qradar_url
            if [ -n "$qradar_url" ]; then
                read_secret_tty "  QRADAR_SEC_TOKEN (entrada oculta; ENTER para pular QRadar): " qradar_token
                qradar_token="$(trim_str "$qradar_token")"
                if [ -n "$qradar_token" ]; then
                    set_env_var "$env_path" "QRADAR_BASE_URL" "$qradar_url"
                    set_env_var "$env_path" "QRADAR_SEC_TOKEN" "$qradar_token"
                    configured_count=$((configured_count + 1))
                    ok "IBM QRadar configurado."
                else
                    warn "Token do QRadar vazio; integracao pulada."
                fi
            fi

            # 2) Trend Vision One
            info "[2/3] Trend Vision One (opcional)"
            local trend_url="" trend_token=""
            read_validated_url "TREND_V1_BASE_URL" "https://api.xdr.trendmicro.com" trend_url
            if [ -n "$trend_url" ]; then
                read_secret_tty "  TREND_V1_API_TOKEN (entrada oculta; ENTER para pular Trend V1): " trend_token
                trend_token="$(trim_str "$trend_token")"
                if [ -n "$trend_token" ]; then
                    set_env_var "$env_path" "TREND_V1_BASE_URL" "$trend_url"
                    set_env_var "$env_path" "TREND_V1_API_TOKEN" "$trend_token"
                    configured_count=$((configured_count + 1))
                    ok "Trend Vision One configurado."
                else
                    warn "Token do Trend Vision One vazio; integracao pulada."
                fi
            fi

            # 3) Wazuh Indexer
            info "[3/3] Wazuh Indexer / OpenSearch (opcional)"
            local wazuh_url="" wazuh_user="" wazuh_pass=""
            read_validated_url "WAZUH_INDEXER_URL" "https://wazuh-indexer.corp.local:9200" wazuh_url
            if [ -n "$wazuh_url" ]; then
                read_tty "  WAZUH_INDEXER_USER (ENTER para pular Wazuh): " wazuh_user
                wazuh_user="$(trim_str "$wazuh_user")"
                if [ -n "$wazuh_user" ]; then
                    read_secret_tty "  WAZUH_INDEXER_PASSWORD (entrada oculta): " wazuh_pass
                    wazuh_pass="$(trim_str "$wazuh_pass")"
                    if [ -n "$wazuh_pass" ]; then
                        set_env_var "$env_path" "WAZUH_INDEXER_URL" "$wazuh_url"
                        set_env_var "$env_path" "WAZUH_INDEXER_USER" "$wazuh_user"
                        set_env_var "$env_path" "WAZUH_INDEXER_PASSWORD" "$wazuh_pass"
                        configured_count=$((configured_count + 1))
                        ok "Wazuh Indexer configurado."
                    else
                        warn "Senha do Wazuh vazia; integracao pulada."
                    fi
                else
                    warn "Usuario do Wazuh vazio; integracao pulada."
                fi
            fi
        else
            info "Ambiente nao-interativo detectado; mantendo conectores opcionais desabilitados."
        fi

        printf '\n'
        if [ "$configured_count" -gt 0 ]; then
            set_env_var "$env_path" "INGESTION_MOCK_MODE" "false"
            active_mode_label="Modo Producao ($configured_count conector(es) ativo(s), INGESTION_MOCK_MODE=false)"
            ok "Modo producao ativado ($configured_count integracao(oes) configurada(s))."
        else
            set_env_var "$env_path" "INGESTION_MOCK_MODE" "true"
            active_mode_label="Modo Demo / Simulado (INGESTION_MOCK_MODE=true)"
            info "Nenhuma API configurada — iniciando em Modo Demo (dados simulados) para voce testar a plataforma imediatamente."
        fi

        chmod 600 "$env_path" 2>/dev/null || true
        ok "Arquivo .env gravado com seguranca em $env_path"
    fi

    # 4. Build & Startup
    printf '\n'
    info "Construindo imagens e iniciando containers (pode levar alguns minutos na primeira vez)..."
    docker compose --profile app up -d --build
    ok "Containers iniciados."

    # 5. Aguardar healthcheck do backend (ate 180s)
    info "Aguardando healthcheck do servico backend (timeout: 180s)..."
    local timeout_sec=180
    local elapsed=0
    local backend_healthy=0

    while [ "$elapsed" -lt "$timeout_sec" ]; do
        local backend_id=""
        backend_id="$(docker compose --profile app ps -q backend 2>/dev/null | head -n 1 || true)"
        local status="starting"
        if [ -n "$backend_id" ]; then
            status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$backend_id" 2>/dev/null || printf 'starting')"
        fi

        if [ "$status" = "healthy" ]; then
            backend_healthy=1
            break
        fi
        if [ "$status" = "unhealthy" ]; then
            printf '\n'
            err "Servico backend reportou status 'unhealthy'."
            info "Execute: docker compose --profile app logs --tail=50 backend"
            return 1
        fi

        printf '.'
        sleep 3
        elapsed=$((elapsed + 3))
    done
    printf '\n'

    if [ "$backend_healthy" -ne 1 ]; then
        err "Timeout (${timeout_sec}s) aguardando o backend ficar saudavel."
        info "Execute: docker compose --profile app logs --tail=50 backend"
        return 1
    fi
    ok "Backend saudavel e pronto."

    # 6. Migracoes Alembic automaticas
    info "Aplicando migracoes do banco de dados (alembic upgrade head)..."
    docker compose --profile app exec -T backend alembic upgrade head
    ok "Banco de dados migrado com sucesso."

    # 7. Resumo final
    printf '\n'
    printf '%s============================================================%s\n' "$c_green" "$c_reset"
    printf '%s  INUNGUIS SOAR instalado e em execucao!%s\n' "$c_bold" "$c_reset"
    printf '%s============================================================%s\n' "$c_green" "$c_reset"
    printf '  Console Web : %shttp://localhost:3000%s\n' "$c_cyan" "$c_reset"
    printf '  API / Docs  : %shttp://localhost:8000/docs%s\n' "$c_cyan" "$c_reset"
    printf '  Modo Ativo  : %s\n' "$active_mode_label"
    printf '  Arquivo .env: %s%s%s\n' "$c_gray" "$env_path" "$c_reset"
    printf '\n'
    printf '%s  Proximo passo util:%s\n' "$c_gray" "$c_reset"
    printf '%s    docker compose --profile app logs -f%s\n' "$c_gray" "$c_reset"
    printf '%s============================================================%s\n' "$c_green" "$c_reset"
    printf '\n'
}

main "$@"
