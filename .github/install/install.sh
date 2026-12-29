#!/bin/sh
# POSIX sh installer for Linux/macOS. Sources are flat; checksums are mandatory.
set -eu
REPO_OWNER=PHPCraftdream
REPO_NAME=tor-socks5
BIN_NAME=tor-socks5
DEFAULT_BASE_URL="https://github.com/$REPO_OWNER/$REPO_NAME"
# Лицензии плоского архива (опциональные члены) и каталог установки лицензий
LICENSE_DIR_NAME=tor-socks5-licenses
LICENSE_NAMES="LICENSE-MIT LICENSE-APACHE"
# Маркер-токен строки PATH: единственная детерминированная строка; uninstall убирает только побайтовые совпадения.
PATH_TOKEN=tor-socks5-installer
# Маркер владения: файл состояния ВНЕ каталога лицензий; без него чужие/legacy пути НЕ трогаются.
STATE_NAME=.tor-socks5-installer-state
STATE_HEADER=tor-socks5-installer-state
# Код "верифицированное отсутствие" (HTTP 404 / локальный файл отсутствует)
NOT_FOUND=97
QUIET=0
err() {
    printf 'Ошибка: %s\n' "$1" >&2
    exit 1
}
# Обычный вывод: подавляется --quiet. Ошибки (err) выводятся всегда.
say() {
    [ "$QUIET" = 1 ] || printf '%s\n' "$1"
}
usage() {
    cat <<EOF
Установка tor-socks5 (готовые бинарники из GitHub releases)
Использование: sh install.sh [ОПЦИИ]
Опции:
  --install-dir DIR   каталог установки (по умолчанию \$HOME/.local/bin)
  --dir DIR           алиас --install-dir
  --version VER       версия релиза ('v' в начале опционален; для зеркала обязательна)
  --base-url URL      плоский источник assets: https://, http://, file:// или каталог;
                      для зеркал всегда укажите --version
  --from-dir DIR      автономная установка из каталога ассетов релиза;
                      только здесь версия может выводиться из имени архива
  --quiet             подавить обычный вывод (ошибки выводятся всегда)
  --no-path           не добавлять каталог установки в $HOME/.profile (см. ниже)
  --uninstall         удалить бинарник/лицензии и свою строку PATH; вызвать 'stop'.
                      При отказе остановите службу вручную, обновите бинарник в том же каталоге и повторите --uninstall
  --help, -h          эта справка
Переменные окружения (аргументы командной строки имеют приоритет):
  TOR_SOCKS5_VERSION, TOR_SOCKS5_INSTALL_DIR, TOR_SOCKS5_BASE_URL,
  TOR_SOCKS5_FROM_DIR, TOR_SOCKS5_NO_PATH, краткие INSTALL_DIR/BASE_URL/FROM_DIR.
PATH: по умолчанию каталог установки добавляется одной помеченной строкой в
$HOME/.profile и $HOME/.bashrc (на macOS ещё и в $HOME/.zshrc — там zsh,
оболочка по умолчанию), чтобы PATH был постоянным для bash и zsh. Если правка
профиля невозможна, установка НЕ прерывается — печатается точная команда для
текущей оболочки. Конфиги не изменяются.
EOF
}
# Точка входа: проверка платформы ДО любого скачивания
detect_target() {
    uname_s=$(uname -s)
    uname_m=$(uname -m)
    case "$uname_s" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) err "неподдерживаемая ОС: $uname_s (поддерживаются Linux и macOS)" ;;
    esac
    case "$uname_m" in
        x86_64|amd64) arch=x86_64 ;;
        arm64|aarch64) arch=aarch64 ;;
        *)
            err "неподдерживаемая архитектура: $uname_m"
            ;;
    esac
    # macOS: надёжное определение нативного ARM под Rosetta
    if [ "$os" = macos ] && [ "$arch" = x86_64 ]; then
        if sysctl -n hw.optional.arm64 2>/dev/null | grep -qx 1; then
            arch=aarch64
        fi
    fi
    case "$os" in
        linux)
            target="$arch-unknown-linux-musl"
            ;;
        macos)
            if [ "$arch" = aarch64 ]; then target=aarch64-apple-darwin; else target=x86_64-apple-darwin; fi
            ;;
    esac
}
# '1.2.3' / 'v1.2.3' -> тег 'v1.2.3'; safe-tag: ASCII alnum/./_/-, первый символ alnum (/, %, ?, # исключены набором — reject)
normalize_version() {
    ver=$1
    case $ver in
        v*) ver=${ver#v} ;;
    esac
    case $ver in
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) err "некорректная версия: $1" ;;
    esac
    tag="v$ver"
}
# Извлечение тега из финального URL redirect-цепочки /releases/latest. Принимается ТОЛЬКО URL вида https://github.com/<owner>/<repo>/releases/tag/<safe-tag>
latest_tag() {
    final_url=$(curl -fsSL --globoff --proto '=https' --proto-redir '=https' --max-time 60 -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO_OWNER/$REPO_NAME/releases/latest") \
        || err "не удалось получить latest release (сетевой сбой?)"
    tag_prefix="https://github.com/$REPO_OWNER/$REPO_NAME/releases/tag/"
    case $final_url in
        "$tag_prefix"*) tag=${final_url#"$tag_prefix"} ;;
        *) err "неожидаемый URL latest release: $final_url" ;;
    esac
    # safe-tag: ASCII alnum/./_/-; /, %, ?, # не входят в набор — reject
    case $tag in
        ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) err "некорректный тег релиза: $tag" ;;
    esac
}
# Скачивание по URL с определением HTTP-статуса. -L: переход по redirect-цепочке (GitHub отдаёт ассеты через redirect); границы redirect'ов задаёт --proto-redir (только исходная схема). --globoff: скобки в base-URL трактуются буквально. Без -f: статус читается из -w '%{http_code}': 200 -> 0; 404 -> NOT_FOUND (верифицированное отсутствие); прочие статусы и транспортные сбои -> err (fallback ЗАПРЕЩЁН). $1 — URL, $2 — файл вывода, $3 — значение --proto/--proto-redir.
fetch_remote() {
    url=$1
    out=$2
    protos=$3
    code=$(curl -sSL --globoff --proto "$protos" --proto-redir "$protos" --max-time 600 \
        -o "$out" -w '%{http_code}' "$url") \
        || err "не удалось скачать (сетевой сбой): $url"
    case $code in
        200) return 0 ;;
        404) return "$NOT_FOUND" ;;
        *) err "неожидаемый HTTP-статус $code при скачивании: $url" ;;
    esac
}
# Локальное копирование. Отсутствующий обычный файл -> NOT_FOUND (это верифицированное отсутствие, допускает fallback на .sha256). Каталог, символическая ссылка (в том числе «висячая») и любой не-regular путь — жёсткая ошибка, а НЕ «отсутствие».
fetch_local() {
    src=$1
    out=$2
    pdir=${src%/*}
    if [ "$pdir" != "$src" ] && [ ! -d "$pdir" ]; then err "родительский каталог недоступен: $pdir"; fi
    if [ -L "$src" ]; then err "путь является символической ссылкой: $src"; fi
    if [ -d "$src" ]; then err "путь является каталогом: $src"; fi
    if [ -f "$src" ]; then
        cat "$src" > "$out" || err "не удалось скопировать: $src"
        return 0
    fi
    return "$NOT_FOUND"
}
# Получить ассет по имени в текущем источнике. 0 — получен, NOT_FOUND — верифицированное отсутствие, иначе err. $1 — имя ассета, $2 — файл вывода
get_asset() {
    name=$1
    out=$2
    case $src_mode in
        dir) fetch_local "$src_root/$name" "$out" ;;
        url-github) fetch_remote "$src_root/releases/download/$tag/$name" "$out" '=https' ;;
        url-https) fetch_remote "$src_root/$name" "$out" '=https' ;;
        url-http) fetch_remote "$src_root/$name" "$out" '=http,https' ;;
        *) err "внутренняя ошибка: неизвестный источник: $src_mode" ;;
    esac
}
# Строгий парсер одиночного checksum-файла (<archive>.sha256): ровно ОДНА строка; 64 hex; затем РОВНО "  " (Unix) или " *" (Windows); затем точное имя архива; опционально один финальный LF или CRLF. Любая вторая строка (в т.ч. пустая) — reject.
expected_hash() {
    sumfile=$1
    want_name=$2
    # Последний байт файла: CR допустим ТОЛЬКО как часть CRLF.
    # od -An -tu1 по последнему байту (command substitution нельзя —
    # она съедает trailing LF)
    last_byte=$(tail -c 1 "$sumfile" | od -An -tu1 | tr -d ' \t\n') || err "не удалось прочитать checksum-файл"
    if [ "$last_byte" = 13 ]; then err "checksum-файл оканчивается голым CR (без LF)"; fi
    rc=0
    EXPECTED_SUM=$(awk -v want="$want_name" '
        {
            if (NR > 1) exit 10
            hex = substr($0, 1, 64)
            sep = substr($0, 65, 2)
            name = substr($0, 67)
        }
        END {
            if (NR != 1) exit 10
            if (length(hex) != 64 || hex ~ /[^0-9a-fA-F]/) exit 11
            if (sep != "  " && sep != " *") exit 12
            sub(/\r$/, "", name)   # один финальный CR от CRLF
            if (name != want) exit 13
            print tolower(hex)
        }
    ' "$sumfile") || rc=$?
    case $rc in
        0) ;;
        10) err "checksum-файл должен содержать ровно одну строку" ;;
        11) err "некорректная SHA256-сумма в checksum-файле" ;;
        12) err "не удалось разобрать checksum-файл (ожидается hex + два пробела или ' *' + имя)" ;;
        13) err "неожидаемое имя файла в checksum" ;;
        *) err "не удалось разобрать checksum-файл" ;;
    esac
}
# Строгий парсер SHA256SUMS: КАЖДАЯ строка — 64 hex + "  "/" *" + имя; пустые строки (в т.ч. между строками) — reject; строка с точным именем архива должна быть РОВНО одна; хеш берётся из неё.
expected_hash_sums() {
    sumfile=$1
    want_name=$2
    rc=0
    EXPECTED_SUM=$(awk -v want="$want_name" '
        {
            if ($0 == "") exit 10
            hex = substr($0, 1, 64)
            sep = substr($0, 65, 2)
            name = substr($0, 67)
            if (length(hex) != 64 || hex ~ /[^0-9a-fA-F]/) exit 11
            if (sep != "  " && sep != " *") exit 12
            sub(/\r$/, "", name)   # один финальный CR от CRLF
            if (name == want) {
                cnt++
                if (cnt > 1) exit 14
                h = tolower(hex)
            }
        }
        END {
            if (cnt != 1) exit 13
            print h
        }
    ' "$sumfile") || rc=$?
    case $rc in
        0) ;;
        10) err "SHA256SUMS содержит пустую строку" ;;
        11) err "некорректная SHA256-сумма в SHA256SUMS" ;;
        12) err "не удалось разобрать SHA256SUMS (ожидается hex + два пробела или ' *' + имя)" ;;
        13) err "в SHA256SUMS нет ровно одной записи для $want_name" ;;
        14) err "в SHA256SUMS несколько записей для $want_name" ;;
        *) err "не удалось разобрать SHA256SUMS" ;;
    esac
}
# Контрольная сумма архива: SHA256SUMS; при верифицированном отсутствии (404/нет файла) — fallback на <archive>.sha256.
resolve_expected_hash() {
    sums_path=$1
    sha_path=$2
    want_name=$3
    rc=0
    get_asset SHA256SUMS "$sums_path" || rc=$?
    if [ "$rc" -eq 0 ]; then expected_hash_sums "$sums_path" "$want_name"; return 0; fi
    if [ "$rc" -ne "$NOT_FOUND" ]; then
        exit 1   # transport/malformed: get_asset уже вывел ошибку и exit 1
    fi
    rc=0
    get_asset "$want_name.sha256" "$sha_path" || rc=$?
    if [ "$rc" -eq 0 ]; then expected_hash "$sha_path" "$want_name"; return 0; fi
    if [ "$rc" -eq "$NOT_FOUND" ]; then
        err "не найден checksum-файл ни SHA256SUMS, ни $want_name.sha256"
    fi
    exit 1
}
# SHA256 архива. stdin-редирект: имена с пробелами не влияют. sha256sum/shasum: hash — ПЕРВОЕ поле; openssl dgst — ПОСЛЕДНЕЕ.
sha256_of() {
    f=$1
    if command -v sha256sum >/dev/null 2>&1; then
        sum=$(sha256sum < "$f") || err "не удалось вычислить SHA256"
        sum=$(printf '%s\n' "$sum" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        sum=$(shasum -a 256 < "$f") || err "не удалось вычислить SHA256"
        sum=$(printf '%s\n' "$sum" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
        sum=$(openssl dgst -sha256 < "$f") || err "не удалось вычислить SHA256"
        sum=$(printf '%s\n' "$sum" | awk '{print $NF}')
    else
        err "не найдена утилита sha256 (sha256sum/shasum/openssl)"
    fi
    case $sum in
        ''|*[!0-9a-f]*) err "утилита sha256 вернула некорректную сумму: $sum" ;;
    esac
    [ "${#sum}" -eq 64 ] || err "утилита sha256 вернула некорректную сумму: $sum"
    printf '%s\n' "$sum"
}
# Список членов tar.gz: только точные плоские имена; ровно один regular $BIN_NAME, не более одного LICENSE-MIT/APACHE; дубликаты, ссылки, не-regular (первый символ tar -tv не '-') — reject.
check_archive_members() {
    archive=$1
    members=$(tar -tzf "$archive") || err "не удалось прочитать архив"
    [ -n "$members" ] || err "архив пуст"
    dup=$(printf '%s\n' "$members" | awk '$0 in seen { print $0 } { seen[$0] = 1 }') \
        || err "не удалось проверить дубликаты членов архива"
    [ -z "$dup" ] || err "дубликаты членов архива: $dup"
    bin_count=$(printf '%s\n' "$members" | grep -cFx "$BIN_NAME") || bin_count=0
    [ "$bin_count" -eq 1 ] || err "в архиве должно быть ровно одно '$BIN_NAME', найдено: $bin_count"
    mit_count=$(printf '%s\n' "$members" | grep -cFx "LICENSE-MIT") || mit_count=0
    [ "$mit_count" -le 1 ] || err "в архиве несколько LICENSE-MIT"
    apa_count=$(printf '%s\n' "$members" | grep -cFx "LICENSE-APACHE") || apa_count=0
    [ "$apa_count" -le 1 ] || err "в архиве несколько LICENSE-APACHE"
    for m in $members; do
        case $m in
            "$BIN_NAME"|"LICENSE-MIT"|"LICENSE-APACHE") ;;
            *) err "в архиве неожидаемый файл: $m" ;;
        esac
    done
    long_list=$(tar -tvzf "$archive") || err "не удалось прочитать архив (список)"
    n_long=$(printf '%s\n' "$long_list" | wc -l | tr -d ' ')
    n_members=$(printf '%s\n' "$members" | wc -l | tr -d ' ')
    [ "$n_long" -eq "$n_members" ] || err "неожидаемый список членов архива"
    printf '%s\n' "$long_list" | while IFS= read -r line; do
        type_flag=${line%"${line#?}"}
        [ "$type_flag" = '-' ] || err "член архива не является обычным файлом"
    done
}
# Безопасное извлечение известного члена в файл (tar -xO, имя валидировано).
extract_member() {
    archive=$1
    member=$2
    out=$3
    tar -xOzf "$archive" "$member" > "$out" || { rm -f "$out"; err "не удалось извлечь: $member"; }
    [ -s "$out" ] || { rm -f "$out"; err "извлечённый файл пуст: $member"; }
}
# Версия из имён файлов локального источника: tor-socks5-<ver>-<target>.tar.gz; legacy v0.2.0 (Linux x86_64, glibc) — GNU-имя. Только однозначная версия.
infer_version() {
    dir=$1
    found=""
    for f in "$dir"/*; do
        [ -f "$f" ] || continue
        name=${f##*/}
        v=
        case $name in
            "$BIN_NAME"-*"-$target".tar.gz)
                v=${name#"$BIN_NAME"-}
                v=${v%-"$target".tar.gz}
                ;;
            "$BIN_NAME"-*-x86_64-unknown-linux-gnu.tar.gz)
                # legacy GNU-имя: принимать только на подходящей платформе
                [ "$os" = linux ] && [ "$arch" = x86_64 ] || continue
                v=${name#"$BIN_NAME"-}
                v=${v%-x86_64-unknown-linux-gnu.tar.gz}
                ;;
        esac
        [ -n "$v" ] || continue
        v=${v#v}
        case $v in
            ''|*[!A-Za-z0-9._-]*) continue ;;
        esac
        found="$found $v"
    done
    [ -n "$found" ] || err "в $dir не найдено архивов вида $BIN_NAME-<версия>-$target.tar.gz; укажите --version"
    unique=$(printf '%s\n' $found | sort -u)
    n_unique=$(printf '%s\n' "$unique" | wc -l | tr -d ' ')
    [ "$n_unique" -eq 1 ] || err "в $dir несколько версий без --version; укажите --version явно. Найдены: $(printf '%s' "$unique" | tr '\n' ' ')"
    tag="v$(printf '%s' "$unique" | tr -d '\n')"
}
# Удаляем ТОЛЬКО пути, сохранённые в переменные после нашего собственного создания
# cleanup (EXIT): откат выполняется ЗДЕСЬ, ровно один раз (tx_active=1 и staging ещё не закоммичен).
cleanup() {
    if [ "${tx_active:-0}" = 1 ] && [ -n "${staging:-}" ] && [ -e "$staging" ]; then
        install_rollback || true
    fi
    if [ -n "${staging:-}" ]; then rm -f "$staging"; fi
    if [ -n "${state_tmp:-}" ]; then rm -f "$state_tmp"; fi
    if [ -n "${lic_stage:-}" ] && [ -d "$lic_stage" ]; then rm -rf "$lic_stage"; fi
    if [ -n "${backup_dir:-}" ] && [ "${rb_keep:-0}" != 1 ] && [ -d "$backup_dir" ]; then rm -rf "$backup_dir"; fi
    if [ -n "${tmp_dir:-}" ] && [ -d "$tmp_dir" ]; then rm -rf "$tmp_dir"; fi
}
# HUP/INT/TERM: exit 130; EXIT-trap (cleanup) выполнит откат и уборку.
on_signal() {
    exit 130
}
# Разбор аргументов и env. Приоритет: CLI > TOR_SOCKS5_* > краткие env.
parse_args() {
    opt_version=${TOR_SOCKS5_VERSION:-}
    opt_install_dir=${TOR_SOCKS5_INSTALL_DIR:-${INSTALL_DIR:-}}
    opt_base_url=${TOR_SOCKS5_BASE_URL:-${BASE_URL:-}}
    opt_from_dir=${TOR_SOCKS5_FROM_DIR:-${FROM_DIR:-}}
    opt_no_path=0
    case ${TOR_SOCKS5_NO_PATH:-} in
        1|true|TRUE|yes|YES) opt_no_path=1 ;;
    esac
    do_uninstall=0; path_profiles=   # set -u: пусто до первого разбора маркера
    while [ $# -gt 0 ]; do
        case $1 in
            --install-dir|--dir)
                [ $# -ge 2 ] || err "$1 требует путь"
                [ -n "$2" ] || err "$1: путь не может быть пустым"
                opt_install_dir=$2
                shift 2
                ;;
            --version)
                [ $# -ge 2 ] || err "--version требует значение"
                [ -n "$2" ] || err "--version: значение не может быть пустым"
                opt_version=$2
                shift 2
                ;;
            --base-url)
                [ $# -ge 2 ] || err "--base-url требует значение"
                [ -n "$2" ] || err "--base-url: значение не может быть пустым"
                opt_base_url=$2
                shift 2
                ;;
            --from-dir)
                [ $# -ge 2 ] || err "--from-dir требует путь"
                [ -n "$2" ] || err "--from-dir: путь не может быть пустым"
                opt_from_dir=$2
                shift 2
                ;;
            --quiet|-q)
                QUIET=1
                shift
                ;;
            --no-path)
                opt_no_path=1
                shift
                ;;
            --uninstall)
                do_uninstall=1
                shift
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                err "неизвестный аргумент: $1"
                ;;
        esac
    done
    if [ -n "$opt_from_dir" ] && [ -n "$opt_base_url" ]; then
        err "--from-dir и --base-url взаимоисключающие"
    fi
}
# Разрешить каталог установки к абсолютному пути; проверки до сети
resolve_install_dir() {
    install_dir=$opt_install_dir
    if [ -z "$install_dir" ]; then
        [ -n "${HOME:-}" ] || err "HOME не задан; укажите --install-dir явно"
        install_dir=$HOME/.local/bin
    fi
    [ "$install_dir" != / ] || err "некорректный каталог установки"
    case $install_dir in
        /*) ;;
        *) install_dir="$(pwd)/$install_dir" ;;
    esac
}
strip_trailing_slashes() {
    while [ "$1" != / ] && [ "${1%/}" != "$1" ]; do set -- "${1%/}"; done
    printf '%s' "$1"
}
# Выбрать источник: режим и корень. Тег должен быть известен К ДОКТачанию. Все источники — ПЛОСКАЯ раскладка <root>/<имя ассета>; завершающий «/» в --base-url допускается; file:// требует абсолютного пути.
resolve_source() {
    if [ -n "$opt_from_dir" ]; then
        src_mode=dir
        case $opt_from_dir in
            /*) src_root=$opt_from_dir ;;
            *) src_root="$(pwd)/$opt_from_dir" ;;
        esac
        [ -d "$src_root" ] || err "--from-dir: каталог не существует: $src_root"
        return
    fi
    if [ -n "$opt_base_url" ] && [ "$opt_base_url" != "$DEFAULT_BASE_URL" ]; then
        base=$opt_base_url
        case $base in
            https://*)
                base=$(strip_trailing_slashes "$base")
                src_mode=url-https
                src_root=$base
                ;;
            http://*)
                base=$(strip_trailing_slashes "$base")
                src_mode=url-http
                src_root=$base
                ;;
            file://*)
                p=${base#file://}
                case $p in
                    /*) ;;
                    *) err "--base-url file://: путь должен быть абсолютным: $base" ;;
                esac
                src_mode=dir
                src_root=$(strip_trailing_slashes "$p")
                ;;
            *)
                case $base in
                    /*) src_root=$base ;;
                    *) src_root="$(pwd)/$base" ;;
                esac
                src_mode=dir
                ;;
        esac
        if [ "$src_mode" = dir ] && [ ! -d "$src_root" ]; then
            err "--base-url: каталог не существует: $src_root"
        fi
        return
    fi
    # Дефолт: GitHub releases — каноническая раскладка releases/download/<tag>/
    src_mode=url-github
    src_root=$DEFAULT_BASE_URL
}
# Разбор маркера установки: строгое содержимое, только известные имена. TRACKED: b=бинарник, m/a=лицензии, P=записи path-profile=.
parse_state() {
    f=$1
    TRACKED=
    path_profiles=
    n=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        if [ "$n" = 1 ]; then
            [ "$line" = "$STATE_HEADER v1" ] \
                || err "маркер установки повреждён (неверный заголовок): $f"
            continue
        fi
        case $line in
            "$BIN_NAME") TRACKED="${TRACKED}b" ;;
            "$LICENSE_DIR_NAME/LICENSE-MIT") TRACKED="${TRACKED}m" ;;
            "$LICENSE_DIR_NAME/LICENSE-APACHE") TRACKED="${TRACKED}a" ;;
            path-profile=*)
                pp=${line#path-profile=}
                [ -n "$pp" ] || err "маркер установки содержит пустую запись path-profile: $f"
                path_profiles="${path_profiles:+$path_profiles
}$pp"
                TRACKED="${TRACKED}P" ;;
            '') err "маркер установки содержит пустую строку: $f" ;;
            *) err "маркер установки содержит неизвестную запись: $f" ;;
        esac
    done < "$f"
    [ "$n" -ge 1 ] || err "маркер установки повреждён (пуст или неверный заголовок): $f"
    case $TRACKED in
        *b*) ;;
        *) err "маркер установки не отслеживает бинарник: $f" ;;
    esac
}
# Точная строка PATH в профиле: детерминирована от каталога; uninstall убирает только побайтовое совпадение целой строки.
path_line_for() {
    printf 'PATH="%s:$PATH"; export PATH  # %s\n' "$1" "$PATH_TOKEN"
}
# Символы, небезопасные в двойных кавычках строки профиля: правка не выполняется.
path_quote_unsafe() {
    case $1 in
        *'"'*|*'\'*|*'$'*|*'`'*) return 0 ;;
    esac
    return 1
}
# POSIX-цитирование одиночными кавычками: безопасно для $, ", `, ' (' -> '\'').
sh_quote() {
    printf "'%s'" "$(printf '%s\n' "$1" | sed "s/'/'\\\\''/g")"
}
# PATH: одной помеченной строкой в .profile и .bashrc (macOS: ещё и .zshrc); opt-out — --no-path; правка нефатальна.
path_setup() {
    path_added=0; path_modified_list=; path_owned_prior_list=; path_created_list=
    [ "$opt_no_path" = 1 ] && return 0
    [ -n "${HOME:-}" ] || { say "HOME не задан — PATH не изменялся"; return 0; }
    if path_quote_unsafe "$install_dir"; then
        say "каталог установки содержит символы, небезопасные для строки профиля — PATH не изменялся"; return 0
    fi
    path_add_one "$HOME/.profile"
    [ "$os" = macos ] && path_add_one "$HOME/.zshrc"
    path_add_one "$HOME/.bashrc"
    path_own_list="$path_modified_list$path_owned_prior_list$path_created_list"
}
# Один профиль ($1). Строгие категории: modified — дописали строку (копия в
# backup_dir); owned_prior — УЖЕ наша по прежнему маркеру: не трогаем при
# откате; created — создали мы. Профиль попадает в список ДО правки.
path_add_one() {
    path_profile=$1
    if { [ -e "$path_profile" ] || [ -L "$path_profile" ]; } && \
        { [ ! -f "$path_profile" ] || [ -L "$path_profile" ]; }; then
        say "профиль не является обычным файлом — PATH не изменялся: $path_profile"; return 0
    fi
    pline=$(path_line_for "$install_dir")
    if [ -f "$path_profile" ] && grep -qxF "$pline" "$path_profile"; then
        case "
${path_profiles:-}
" in *"
$path_profile
"*) path_added=1; path_owned_prior_list="$path_owned_prior_list$path_profile
" ;;
        esac
        return 0
    fi
    if [ -f "$path_profile" ]; then
        cat "$path_profile" > "$backup_dir/path-${path_profile##*/}" \
            || { say "не удалось сохранить копию профиля — PATH не изменялся"; return 0; }
        path_modified_list="$path_modified_list$path_profile
"
    else
        path_created_list="$path_created_list$path_profile
"
    fi
    path_added=1
    if [ -f "$path_profile" ] && [ -s "$path_profile" ]; then
        # без финального LF — дописать перевод строки, иначе строки склеятся
        last_byte=$(tail -c 1 "$path_profile" | od -An -tu1 | tr -d ' \t\n') \
            || { say "не удалось прочитать профиль — PATH не изменялся: $path_profile"; return 0; }
        [ "$last_byte" = 10 ] || printf '\n' >> "$path_profile"
    fi
    if printf '%s\n' "$pline" >> "$path_profile"; then :;
    else
        say "не удалось добавить строку PATH в профиль — PATH не изменялся: $path_profile"
    fi
}
# Откат строк PATH: только записи path-profile маркера, побайтно; отсутствующий профиль — не нужен.
path_unreverse() {
    uline=$(path_line_for "$install_dir")
    while IFS= read -r pf; do
        [ -n "$pf" ] || continue
        if [ ! -e "$pf" ] && [ ! -L "$pf" ]; then
            say "профиль $pf отсутствует — строка PATH не требуется"; continue
        fi
        [ -f "$pf" ] && [ ! -L "$pf" ] || err "профиль PATH не является обычным файлом: $pf"
        n_lines=$(grep -cxF "$uline" "$pf") || n_lines=0
        [ "$n_lines" -le 1 ] || err "в профиле несколько строк PATH этого установщика: $pf"
        if [ "$n_lines" -eq 0 ]; then
            say "строка PATH этого установщика не найдена в $pf (возможно, удалена вручную)"; continue
        fi
        tmpf=$(mktemp "${pf}.tor-socks5.XXXXXX") \
            || err "не удалось создать временный файл для правки профиля"
        awk -v want="$uline" '$0 == want { next } { print }' "$pf" > "$tmpf" \
            || { rm -f "$tmpf"; err "не удалось отфильтровать профиль: $pf"; }
        # Пустой после удаления нашей строки — удалить профиль целиком; иначе перезапись cat вместо mv.
        if [ ! -s "$tmpf" ]; then
            rm -f "$tmpf"
            rm -f "$pf" || err "не удалось удалить профиль: $pf"
            path_removed=1
        elif cat "$tmpf" > "$pf"; then rm -f "$tmpf"; path_removed=1
        else rm -f "$tmpf"; err "не удалось записать профиль: $pf"; fi
    done <<UREOF
$path_profiles
UREOF
}
xdg_config_for() {
    EXPECTED_BIN="$2" awk '
        function parse_exec(s, a, i, c, bs, once, n, token, quoted, started) {
            bs = sprintf("%c", 92); once = ""
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                if (c == bs && substr(s, i + 1, 1) == bs) {
                    once = once bs; i++
                } else once = once c
            }
            n = 0; token = ""; quoted = 0; started = 0
            for (i = 1; i <= length(once); i++) {
                c = substr(once, i, 1)
                if (c == "\"") { quoted = !quoted; started = 1 }
                else if (c == bs && quoted && i < length(once)) {
                    token = token substr(once, ++i, 1); started = 1
                } else if (c == "%" && quoted && substr(once, i + 1, 1) == "%") {
                    token = token "%"; i++; started = 1
                } else if ((c == " " || c == "\t") && !quoted) {
                    if (started) { a[++n] = token; token = ""; started = 0 }
                } else { token = token c; started = 1 }
            }
            if (quoted) return 0
            if (started) a[++n] = token
            return n
        }
        /^Exec=/ {
            n = parse_exec(substr($0, 6), args)
            if (n >= 3 && args[1] == ENVIRON["EXPECTED_BIN"] && args[2] == "--config" && args[3] != "") {
                print args[3]; exit
            }
        }
    ' "$1"
}
plist_config_for() {
    EXPECTED_BIN="$2" awk '
        function decode(s) {
            gsub(/&quot;/, "\"", s)
            gsub(/&gt;/, ">", s)
            gsub(/&lt;/, "<", s)
            gsub(/&amp;/, "\\&", s)
            return s
        }
        /<array>/ { inside = 1; next }
        inside && /<\/array>/ { exit }
        inside {
            value = $0
            sub(/^[[:space:]]*<string>/, "", value)
            sub(/<\/string>[[:space:]]*$/, "", value)
            if (value == $0) next
            count++
            if (count == 1 && decode(value) != ENVIRON["EXPECTED_BIN"]) exit
            if (count == 2 && decode(value) != "--config") exit
            if (count == 3) { print decode(value); exit }
        }
    ' "$1"
}
refuse_registered_configs() {
    if [ "$os" = linux ]; then
        reg_pattern='tor-socks5-lc-*.desktop'
        config_parser=xdg_config_for
        case ${XDG_CONFIG_HOME:-} in
            /*) reg_dir=$XDG_CONFIG_HOME/autostart ;;
            *) [ -n "${HOME:-}" ] || err "не удалось определить каталог регистраций автозапуска: задайте абсолютный XDG_CONFIG_HOME или HOME"
               reg_dir=$HOME/.config/autostart ;;
        esac
    else
        [ -n "${HOME:-}" ] || err "не удалось определить каталог регистраций автозапуска: HOME не задан"
        reg_dir=$HOME/Library/LaunchAgents
        reg_pattern='app.tor-socks5.lc-*.plist'
        config_parser=plist_config_for
    fi
    found=0
    installed_dir=$(CDPATH= cd "$install_dir" && pwd -P) || err "не удалось определить каталог установки"
    registered_bin=$installed_dir/$BIN_NAME
    for reg in "$reg_dir"/$reg_pattern; do
        [ -f "$reg" ] || continue
        config=$("$config_parser" "$reg" "$registered_bin") \
            || err "не удалось разобрать регистрацию автозапуска: $reg"
        [ -n "$config" ] || continue
        printf 'Config %s из %s нужно отключить: %s --config %s disable --now\n' "$(sh_quote "$config")" "$reg" "$(sh_quote "$registered_bin")" "$(sh_quote "$config")" >&2
        found=1
    done
    [ "$found" -eq 0 ] || err "для этого бинарника остались регистрации автозапуска; удаление НЕ выполнено. Отключите показанные конфигурации по очереди (disable --now), затем повторите --uninstall"
}
# Удаление только отслеживаемых путей; matching registrations are refused before stop.
do_uninstall_cmd() {
    state_file=$install_dir/$STATE_NAME
    if [ ! -e "$state_file" ] && [ ! -L "$state_file" ]; then
        err "в $install_dir нет установки, выполненной этим установщиком (нет маркера $STATE_NAME); ничего не удалено"
    fi
    [ -f "$state_file" ] && [ ! -L "$state_file" ] \
        || err "маркер установки не является обычным файлом: $state_file"
    parse_state "$state_file"
    removed=0
    # Остановка: ДО отката PATH и любых удалений (сбой — abort до изменений).
    stopped=0
    case $TRACKED in
        *b*)
            dest=$install_dir/$BIN_NAME
            if [ -d "$dest" ] || [ -L "$dest" ]; then
                err "путь бинарника не является обычным файлом: $dest"
            fi
            refuse_registered_configs
            if [ -f "$dest" ] && [ -x "$dest" ]; then
                "$dest" stop </dev/null >/dev/null 2>&1 \
                    || err "не удалось остановить работающий экземпляр: $(sh_quote "$dest") stop завершился с ошибкой; удаление НЕ выполнено — остановите службу вручную средствами ОС/диспетчера служб, обновите tor-socks5 в том же каталоге установки, затем повторите --uninstall"
            fi
            stopped=1
            ;;
    esac
    # Откат PATH после остановки: только записи path-profile маркера, побайтно.
    path_removed=0
    case $TRACKED in *P*) path_unreverse ;; esac
    case $TRACKED in
        *b*)
            if [ "$stopped" = 1 ]; then
                rm -f "$dest" || err "не удалось удалить: $dest"
                say "Удалён бинарник: $dest"; removed=1
            fi ;;
    esac
    lic_dir=$install_dir/$LICENSE_DIR_NAME
    if [ -L "$lic_dir" ]; then
        err "каталог лицензий является символической ссылкой: $lic_dir"
    fi
    un_names=
    case $TRACKED in *m*) un_names="$un_names LICENSE-MIT" ;; esac
    case $TRACKED in *a*) un_names="$un_names LICENSE-APACHE" ;; esac
    for n in ${un_names:-}; do
        p=$lic_dir/$n
        if [ -d "$p" ] && [ ! -L "$p" ]; then
            err "путь лицензии является каталогом: $p"
        fi
        if [ -e "$p" ] || [ -L "$p" ]; then
            rm -f "$p" || err "не удалось удалить: $p"
            removed=1
        fi
    done
    if [ -n "${un_names:-}" ] && [ -d "$lic_dir" ]; then
        # Только rmdir: чужие файлы внутри не удаляются
        rmdir "$lic_dir" 2>/dev/null \
            || say "Каталог $lic_dir содержит посторонние файлы — оставлен без изменений"
    fi
    rm -f "$state_file" || err "не удалось удалить маркер: $state_file"
    if [ "$removed" -eq 0 ]; then
        err "в $install_dir нет файлов, отслеживаемых маркером; ничего не удалено"
    fi
    if [ "$path_removed" = 1 ]; then
        say "Строка PATH убрана из:"; say "$path_profiles"; fi
}
# Откат частичной установки: лицензии из копий, удаление созданного нами, маркер, PATH; при сбое копии сохраняются (rb_keep=1).
install_rollback() {
    tx_active=0   # одноразовость: cleanup/on_signal не откатят повторно
    rb_fail=0
    if [ "${path_added:-}" = 1 ]; then
        # modified — восстановить из $backup_dir/path-*; created — удалить,
        # ТОЛЬКО если содержат ровно нашу строку; owned_prior — не трогаем.
        while IFS= read -r pf; do
            [ -n "$pf" ] || continue
            if [ -f "$backup_dir/path-${pf##*/}" ]; then
                if { [ -f "$pf" ] && [ ! -L "$pf" ]; } \
                    && cat "$backup_dir/path-${pf##*/}" > "$pf"; then :; else rb_fail=1; fi
            elif [ -f "$pf" ] && [ "$(cat "$pf")" = "$(path_line_for "$install_dir")" ]; then
                rm -f "$pf"
            fi
        done <<RBL
$path_modified_list$path_created_list
RBL
    fi
    for n in $lic_replaced; do
        if [ -f "$backup_dir/$n" ]; then
            if [ -e "$lic_dir/$n" ] || [ -L "$lic_dir/$n" ]; then rm -f "$lic_dir/$n" || rb_fail=1; fi
            mv -f "$backup_dir/$n" "$lic_dir/$n" || rb_fail=1
        fi
    done
    for n in $lic_new; do
        if [ -e "$lic_dir/$n" ] || [ -L "$lic_dir/$n" ]; then rm -f "$lic_dir/$n" || rb_fail=1; fi
    done
    if [ "$lic_dir_created" = 1 ] && [ -d "$lic_dir" ]; then
        rmdir "$lic_dir" 2>/dev/null || rb_fail=1
    fi
    if [ -f "$backup_dir/state" ]; then
        if [ -e "$state_file" ] || [ -L "$state_file" ]; then rm -f "$state_file" || rb_fail=1; fi
        mv -f "$backup_dir/state" "$state_file" || rb_fail=1
    elif [ "$state_committed" = 1 ] && { [ -e "$state_file" ] || [ -L "$state_file" ]; }; then
        rm -f "$state_file" || rb_fail=1
    fi
    if [ "$rb_fail" = 1 ]; then
        rb_keep=1
        printf 'Ошибка отката: установка завершена частично; резервные копии сохранены в %s\n' \
            "$backup_dir" >&2
    else
        rm -rf "$backup_dir" 2>/dev/null || rb_keep=1
    fi
}
# Коммит лицензий из staging (без бинарника); заменённые — в backup_dir.
commit_licenses() {
    if [ ! -d "$lic_dir" ]; then
        mkdir "$lic_dir" || { install_rollback; err "не удалось создать каталог лицензий: $lic_dir"; }
        lic_dir_created=1
        chmod 755 "$lic_dir" || { install_rollback; err "не удалось назначить права каталогу лицензий"; }
    fi
    for n in $lic_names; do
        t=$lic_dir/$n
        if [ -e "$t" ] || [ -L "$t" ]; then
            case " $prior_lic " in
                *" $n "*) ;;
                *) install_rollback; err "отказ: $t существует, но не принадлежит этой установке" ;;
            esac
            [ -f "$t" ] && [ ! -L "$t" ] \
                || { install_rollback; err "путь лицензии не является обычным файлом: $t"; }
            lic_replaced="$lic_replaced $n"
            mv "$t" "$backup_dir/$n" \
                || { install_rollback; err "не удалось сохранить предыдущую лицензию: $t"; }
        else
            lic_new="$lic_new $n"
        fi
        mv "$lic_stage/$n" "$t" \
            || { install_rollback; err "не удалось установить лицензию: $t"; }
    done
}
main() {
    parse_args "$@"
    detect_target
    resolve_install_dir
    if [ "$do_uninstall" = 1 ]; then
        do_uninstall_cmd
        return 0
    fi
    resolve_source
    [ -z "$opt_base_url" ] || [ -n "$opt_version" ] \
        || err "не указан --version для зеркала --base-url (включая file:// и локальный каталог)"
    if [ -n "$opt_version" ]; then
        normalize_version "$opt_version"
    elif [ -n "$opt_from_dir" ]; then
        infer_version "$src_root"
    else
        latest_tag
    fi
    # Legacy v0.2.0: Linux x86_64 — только GNU-ассет с подтверждённой glibc
    if [ "$os" = linux ] && [ "$tag" = v0.2.0 ]; then
        [ "$arch" = x86_64 ] || err "релиз v0.2.0 содержит Linux GNU только для x86_64"
        command -v getconf >/dev/null 2>&1 && getconf GNU_LIBC_VERSION 2>/dev/null | grep -q '^glibc ' \
            || err "релиз v0.2.0 требует явно подтверждённую GNU libc"
        target=x86_64-unknown-linux-gnu
    fi
    # umask 077: наши файлы (в т.ч. staging) недоступны другим пользователям
    umask 077
    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/tor-socks5.XXXXXX") || err "не удалось создать временный каталог"
    trap cleanup EXIT
    trap on_signal HUP INT TERM
    archive_name="$BIN_NAME-$tag-$target.tar.gz"
    rc=0
    get_asset "$archive_name" "$tmp_dir/$archive_name" || err "не удалось скачать $archive_name"
    sums_path=$tmp_dir/SHA256SUMS
    sha_path=$tmp_dir/$archive_name.sha256
    resolve_expected_hash "$sums_path" "$sha_path" "$archive_name"
    actual=$(sha256_of "$tmp_dir/$archive_name")
    [ "$actual" = "$EXPECTED_SUM" ] || err "SHA256 не совпадает (ожидалось $EXPECTED_SUM, получено $actual)"
    check_archive_members "$tmp_dir/$archive_name"
    if [ -e "$install_dir" ] && [ ! -d "$install_dir" ]; then
        err "путь установки существует и не является каталогом: $install_dir"
    fi
    mkdir -p "$install_dir" || err "не удалось создать каталог установки: $install_dir"
    [ -d "$install_dir" ] || err "каталог установки недоступен: $install_dir"
    # Отказ: назначение — существующий каталог (в т.ч. symlink-to-dir), иначе mv вложит candidate внутрь.
    if [ -d "$install_dir/$BIN_NAME" ] || [ -L "$install_dir/$BIN_NAME" ]; then
        if [ -L "$install_dir/$BIN_NAME" ]; then
            err "путь назначения является символической ссылкой: $install_dir/$BIN_NAME"
        fi
        err "путь назначения является каталогом: $install_dir/$BIN_NAME"
    fi
    state_file=$install_dir/$STATE_NAME
    lic_dir=$install_dir/$LICENSE_DIR_NAME
    lic_names=
    for m in $members; do
        case $m in
            LICENSE-MIT|LICENSE-APACHE) lic_names="$lic_names $m" ;;
        esac
    done
    # Каталог лицензий: только real-dir (не symlink) и только с ВАЛИДНЫМ
    # маркером; при переустановке наши лицензии сохраняются (state — объединение).
    prior_lic=
    if [ -e "$state_file" ] || [ -L "$state_file" ]; then
        [ -f "$state_file" ] && [ ! -L "$state_file" ] \
            || err "маркер установки не является обычным файлом: $state_file"
        parse_state "$state_file"
        case $TRACKED in
            *m*) prior_lic="$prior_lic LICENSE-MIT" ;;
        esac
        case $TRACKED in
            *a*) prior_lic="$prior_lic LICENSE-APACHE" ;;
        esac
    fi
    if [ -e "$lic_dir" ] || [ -L "$lic_dir" ]; then
        [ -d "$lic_dir" ] && [ ! -L "$lic_dir" ] \
            || err "путь лицензий существует и не является каталогом: $lic_dir"
        [ -n "$prior_lic" ] \
            || err "каталог лицензий создан не этим установщиком (нет маркера $STATE_NAME): $lic_dir"
    fi
    # Извлечение бинарника в staging рядом с destination (та же ФС = атомарный mv); бинарник — ПОСЛЕДНИМ.
    staging=$(mktemp "$install_dir/.tor-socks5.XXXXXX") || err "не удалось создать staging-файл"
    extract_member "$tmp_dir/$archive_name" "$BIN_NAME" "$staging"
    chmod 755 "$staging"
    lic_stage=
    if [ -n "$lic_names" ]; then
        lic_stage=$(mktemp -d "$install_dir/.tor-socks5-lic.XXXXXX") || err "не удалось создать staging каталога лицензий"
        for n in $lic_names; do
            extract_member "$tmp_dir/$archive_name" "$n" "$lic_stage/$n"
            chmod 644 "$lic_stage/$n"
        done
    fi
    backup_dir=$(mktemp -d "$install_dir/.tor-socks5-bak.XXXXXX") \
        || err "не удалось создать каталог резервных копий"
    lic_dir_created=0; state_committed=0; lic_new=; lic_replaced=
    path_added=0; path_modified_list=; path_owned_prior_list=; path_created_list=
    path_own_list=
    # Откат активен ДО правок PATH и до конца транзакции (через staging маркера).
    tx_active=1
    path_setup   # PATH: внутри транзакции, до коммита маркера
    # Маркер: staging и коммит ДО атомарной замены бинарника; откат восстанавливает.
    state_tmp=$(mktemp "$install_dir/.tor-socks5.XXXXXX") || err "не удалось создать staging маркера"
    state_names=
    for n in $LICENSE_NAMES; do
        case " $prior_lic $lic_names " in
            *" $n "*) state_names="$state_names $n" ;;
        esac
    done
    # Владение строками в новом маркере: обычная установка — все записи этой
    # установки (path_own_list); opt-out переустановка — правок PATH не было,
    # ранее владевшие записи (path_profiles) переносятся без изменений.
    if [ "$opt_no_path" = 1 ]; then own_list=$path_profiles; else own_list=$path_own_list; fi
    {
        printf '%s v1\n' "$STATE_HEADER"
        printf '%s\n' "$BIN_NAME"
        for n in $state_names; do printf '%s/%s\n' "$LICENSE_DIR_NAME" "$n"; done
        while IFS= read -r pf; do
            [ -n "$pf" ] || continue   # пустой heredoc при opt-out — без записи
            printf 'path-profile=%s\n' "$pf"
        done <<PPEOF
$own_list
PPEOF
    } > "$state_tmp"
    chmod 644 "$state_tmp" \
        || { rm -f "$state_tmp"; install_rollback; err "не удалось назначить права маркеру: $state_tmp"; }
    if [ -e "$state_file" ] || [ -L "$state_file" ]; then
        [ -f "$state_file" ] && [ ! -L "$state_file" ] \
            || { rm -f "$state_tmp"; err "маркер установки не является обычным файлом: $state_file"; }
        mv "$state_file" "$backup_dir/state" \
            || { rm -f "$state_tmp"; err "не удалось сохранить предыдущий маркер: $state_file"; }
    fi
    if mv "$state_tmp" "$state_file"; then
        state_committed=1
    else
        rm -f "$state_tmp"
        install_rollback
        err "не удалось установить маркер: $state_file"
    fi
    if [ -n "$lic_names" ]; then
        commit_licenses
    fi
    # Атомарная замена бинарника — последняя операция установки
    if mv -f "$staging" "$install_dir/$BIN_NAME"; then
        staging=
    else
        rm -f "$staging"
        staging=
        install_rollback
        err "не удалось установить бинарник"
    fi
    # успех: временные пути больше не нужны
    rm -rf "$backup_dir" 2>/dev/null || :; backup_dir=
    if [ -n "$lic_stage" ] && [ -d "$lic_stage" ]; then rm -rf "$lic_stage"; fi
    lic_stage=
    tx_active=0
    trap - EXIT HUP INT TERM
    rm -rf "$tmp_dir"; tmp_dir=
    say "Установлено: $install_dir/$BIN_NAME (релиз $tag)"
    say "Запуск: $(sh_quote "$install_dir/$BIN_NAME")"
    if [ "$opt_no_path" = 1 ]; then
        say 'PATH не изменялся (--no-path).'
    elif [ "${path_added:-}" = 1 ]; then
        say "Для новых оболочек каталог добавлен в:"; say "$path_own_list"
    fi
    case ":${PATH:-}:" in
        *":$install_dir:"*) say 'Каталог установки уже есть в PATH текущей оболочки.' ;;
        *) # точная команда для ТЕКУЩЕЙ оболочки; небезопасные символы ($, ",
           # `, ', \) цитируются одиночными кавычками
           say 'Чтобы команда была доступна в ТЕКУЩЕЙ оболочке, выполните:'
           if path_quote_unsafe "$install_dir"; then say "    export PATH=$(sh_quote "$install_dir"):\$PATH"
           else say "    export PATH=\"$install_dir:\$PATH\""; fi ;;
    esac
}
main "$@"
