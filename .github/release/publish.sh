#!/usr/bin/env bash
# Публикация GitHub Release по валидированному тегу. Запускать из корня checkout
# (не из каталога артефактов); все сетевые вызовы — только через `gh` в PATH
# (в тестах подменяется stub'ом).
#
# === Контракт для тестов ===
# Аргументы: без аргументов (обычный режим публикации) или ровно один аргумент
# `--preflight`. Любой другой аргумент — ошибка exit 1 (без gh-вызовов).
#
# Режим --preflight (read-only на remote): выполняет все проверки обычного
# режима до любых gh-мутаций — шаг 0 (validate-tag.sh + сверка PRERELEASE), шаг 1
# (комплект/симлинки/пустые файлы, побайтная сверка .sha256, генерация/сверка
# SHA256SUMS локально в ARTIFACTS_DIR, source-companion verify), шаг 2 (read-only gh: состояние релиза) и шаг 2.5 (tag identity:
# refs/tags/$TAG == SOURCE_COMMIT). Затем exit 0 ДО любых мутаций:
#   - absent|draft → в $GITHUB_OUTPUT пишется multiline-блок `subjects<<EOF`
#     с точными путями всех 29 валидированных файлов (28 ассетов + объединённый
#     SHA256SUMS, по одному на строку, без glob) для actions/attest subject-path;
#   - published → вывода нет (outputs.subjects пуст — workflow пропускает
#     attestation), скрипт продолжает работу и завершается обычным no-op
#     (проверка полноты/класса ассетов).
# Без GITHUB_OUTPUT блок subjects печатается в stdout в том же формате.
# Входные данные (env):
#   TAG           — имя тега (vX.Y.Z или vX.Y.Z-prerelease); повторно валидируется
#                   через .github/release/validate-tag.sh, класс сверяется с PRERELEASE;
#   PRERELEASE    — true|false (из validate-tag.sh);
#   ARTIFACTS_DIR — directory containing the 28 release files (7 archives,
#                   7 source companions, 14 checksum files); all entries are
#                   non-empty regular files, not symlinks. The combined
#                   SHA256SUMS may already exist here (then it is byte-checked,
#                   never silently ignored); otherwise publish.sh generates it
#                   deterministically, giving 29 local/upload/attested files.
#   GH_TOKEN      — GitHub token (set by workflow; never printed);
#   SOURCE_COMMIT — full checkout object ID bound to the source companions;
#   REMOTE_REPO   — "owner/name" (github.repository in workflow); never printed.
# Выход: exit 0 — успех; exit 1 — ошибка любого шага. Прогресс — в stdout/stderr.
# Step 0 (offline): validate TAG with validate-tag.sh; prerelease= from its output
# must match PRERELEASE or fail.
# Step 1 (local): strict artifact entry checks and byte-for-byte .sha256 comparison:
# recalculate archive sha256 (check sha256sum status separately, not in a pipeline),
# then cmp <(printf '<hash>  <name>\n') for tar.gz and <(printf '<hash> *<name>')
# without LF for zip. Bad hex/CRLF/second line/hash mismatch fails WITHOUT gh calls.
# After the per-archive checks the combined SHA256SUMS is generated (or, if
# already present, byte-validated): a deterministic manifest of all 14 binary
# and source archives (sorted, LC_ALL=C), normal '<hash>  <name>' + LF format,
# sidecars themselves are NOT listed.
# Source verification regenerates Cargo vendor data and may access the registry.
# Step 2 (read-only gh): query "repos/$REMOTE_REPO/releases" with gh api and
# jq for the exact tag => absent | draft | published. API/network failure is
# explicit, never 'absent'. An empty list is honestly 'absent'. This
# paginated, validated list is ALSO the only source of the release ID for an
# existing draft (get-by-tag is never used for drafts), and it is refreshed
# right after `gh release create` to learn the new draft's ID.
# Step 2.5 (read-only gh): refs/tags/$TAG must point exactly at SOURCE_COMMIT,
# verified via gh api repos/$REMOTE_REPO/commits/refs/tags/$TAG --jq .sha
# (that endpoint peels annotated tags to the commit) BEFORE create/upload and
# again immediately before the publication PATCH.
# Step 3 (mutations): a complete published release (one asset per name, size>0,
# state=uploaded) of the matching class is a no-op, exit 0 without a success
# message; any mismatch fails without mutations. Already-published LEGACY
# releases with exactly the 28 pre-SHA256SUMS assets stay a no-op: absence of
# the combined SHA256SUMS asset is the ONLY tolerated deviation there; if a
# SHA256SUMS asset is present it must itself be a valid single asset (a
# malformed/present combined file is never ignored). Draft/absent requires a
# fresh typed GET before upload, then uploads all 29 files (28 + SHA256SUMS),
# validates state/assets/sizes, PATCHes publication, and validates typed
# readback/assets/sizes. The local size
# manifest is calculated before the first gh call; published sizes are not
# compared with local rebuilds. Validate release ID before URL mutations and fail
# on duplicate matching releases.

set -euo pipefail

fail() { echo "ОШИБКА (publish.sh): $*" >&2; exit 1; }

# === Разбор аргументов: без аргументов или ровно --preflight ===
PREFLIGHT=false
case "${1:-}" in
  "") [ $# -eq 0 ] || fail "пустой аргумент недопустим (допустимо: без аргументов или --preflight)" ;;
  --preflight) PREFLIGHT=true ;;
  *) fail "неизвестный аргумент: '$1' (допустимо только --preflight)" ;;
esac
[ $# -le 1 ] || fail "ожидается не более одного аргумента (--preflight)"

[ -n "${TAG:-}" ] || fail "не задан env TAG"
[ -n "${PRERELEASE:-}" ] || fail "не задан env PRERELEASE"
[ -n "${ARTIFACTS_DIR:-}" ] || fail "не задан env ARTIFACTS_DIR"
[ -n "${REMOTE_REPO:-}" ] || fail "не задан env REMOTE_REPO"
[ -n "${GH_TOKEN:-}" ] || fail "не задан env GH_TOKEN"
[ "$PRERELEASE" = "true" ] || [ "$PRERELEASE" = "false" ] || fail "PRERELEASE должен быть true|false"

# === Шаг 0: повторная валидация тега и сверка класса prerelease ===
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vt_out="$(bash "$script_dir/validate-tag.sh" "$TAG")" || fail "тег '$TAG' не прошёл validate-tag.sh"
vt_pre="$(printf '%s\n' "$vt_out" | sed -n 's/^prerelease=//p')"
[ "$vt_pre" = "$PRERELEASE" ] || fail "класс тега (validate-tag.sh: prerelease=$vt_pre) не совпадает с PRERELEASE=$PRERELEASE"

# === Expected assets: 4 Linux targets + 2 Apple targets + 1 Windows target ===
UNIX_TARGETS="x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-unknown-linux-musl x86_64-apple-darwin aarch64-apple-darwin"
WIN_TARGETS="x86_64-pc-windows-msvc"

# === Step 1: strict local artifact validation (before release operations) ===

shopt -s dotglob nullglob

expected_files=""
for t in $UNIX_TARGETS; do
  expected_files="$expected_files tor-socks5-$TAG-$t.tar.gz tor-socks5-$TAG-$t.tar.gz.sha256"
done
for t in $WIN_TARGETS; do
  expected_files="$expected_files tor-socks5-$TAG-$t.zip tor-socks5-$TAG-$t.zip.sha256"
done
for t in $UNIX_TARGETS $WIN_TARGETS; do
  expected_files="$expected_files tor-socks5-$TAG-$t-source.tar.gz tor-socks5-$TAG-$t-source.tar.gz.sha256"
done

in_expected() { # имя файла входит в список ожидаемых
  local b="$1" f
  for f in $expected_files; do [ "$b" = "$f" ] && return 0; done
  return 1
}

[ -d "$ARTIFACTS_DIR" ] || fail "ARTIFACTS_DIR не существует или не каталог: $ARTIFACTS_DIR"

expected_count=0
for f in $expected_files; do
  expected_count=$((expected_count + 1))
  p="$ARTIFACTS_DIR/$f"
  [ -e "$p" ] || fail "не найден файл: $f"
  [ -L "$p" ] && fail "файл является symlink: $f"
  [ -f "$p" ] || fail "не обычный файл: $f"
  [ -s "$p" ] || fail "файл пуст: $f"
done

# Every directory entry (dotglob: including hidden files, dangling symlinks, directories)
# must be one of the 28 expected names, or the combined SHA256SUMS (whose content
# is byte-validated below — a malformed one present here is never ignored).
# Do not remove extras — fail instead.
actual_count=0
for p in "$ARTIFACTS_DIR"/*; do
  actual_count=$((actual_count + 1))
  b="${p##*/}"
  if ! in_expected "$b" && [ "$b" != "SHA256SUMS" ]; then
    fail "посторонняя запись в каталоге артефактов: $b"
  fi
  [ -e "$p" ] || fail "запись является dangling symlink: $b"
  [ -L "$p" ] && fail "запись является symlink: $b"
  [ -f "$p" ] || fail "запись не обычный файл: $b"
  [ -s "$p" ] || fail "файл пуст: $b"
done

# Побайтная сверка .sha256: пересчёт sha256 (статус НЕ маскируем pipeline'ом),
# затем точное сравнение ожидаемой строки через cmp с process substitution.
# tar.gz: "<hash>  <имя>\n" (два пробела, LF); zip: "<hash> *<имя>" без LF.
verify_checksum() {
  local archive_name="$1" archive="$ARTIFACTS_DIR/$1" sum_file="$ARTIFACTS_DIR/$1.sha256" out actual
  # sha256sum читает архив через stdin: имя файла не попадает в вывод и не может
  # сбить парсинг (filename-escaping). Вывод формы "<hash> -" — берём 1-е поле.
  out="$(sha256sum < "$archive")" || fail "не удалось посчитать sha256 для $archive_name"
  actual="${out%% *}"
  # Настоящая hex-валидация: ровно 64 символа [0-9a-f].
  case "$actual" in
    *[!0-9a-f]*|"") fail "sha256sum вернул не 64 hex-символа для $archive_name" ;;
  esac
  [ "${#actual}" -eq 64 ] || fail "sha256sum вернул не 64 hex-символа для $archive_name"
  if [[ "$archive_name" == *.zip ]]; then
    cmp -s <(printf '%s *%s' "$actual" "$archive_name") "$sum_file" \
      || fail "checksum-файл $archive_name.sha256 не совпадает с ожидаемым (формат: '<hash> *<имя>', без LF)"
  else
    cmp -s <(printf '%s  %s\n' "$actual" "$archive_name") "$sum_file" \
      || fail "checksum-файл $archive_name.sha256 не совпадает с ожидаемым (формат: '<hash>  <имя>' + LF)"
  fi
}

for f in $expected_files; do
  case "$f" in
    *.sha256) : ;;
    *) verify_checksum "$f" ;;
  esac
done
echo "Шаг 1: комплект из $expected_count файлов и контрольные суммы в порядке."

# === Combined SHA256SUMS: deterministic digest manifest of all 14 archives ===
# All 14 archives (7 binaries + 7 source companions), sorted LC_ALL=C, in the
# normal '<hash>  <name>' + LF sha256sum text format. The 14 .sha256 sidecars
# are NOT listed. Hashes are computed directly here; every sidecar was just
# verified byte-for-byte against the same recomputation, so 'from sidecars'
# and 'computed' agree by construction.
sums_archives="$(printf '%s\n' $expected_files | grep -v '\.sha256$' | LC_ALL=C sort)"
[ -n "$sums_archives" ] || fail "пустой список архивов для SHA256SUMS"
[ "$(printf '%s\n' "$sums_archives" | grep -c .)" -eq 14 ] \
  || fail "ожидалось ровно 14 архивов для SHA256SUMS"
sums_expected="$(cd "$ARTIFACTS_DIR" && sha256sum $sums_archives)" \
  || fail "не удалось вычислить совмещённый SHA256SUMS"
if [ -e "$ARTIFACTS_DIR/SHA256SUMS" ]; then
  cmp -s <(printf '%s\n' "$sums_expected") "$ARTIFACTS_DIR/SHA256SUMS" \
    || fail "существующий SHA256SUMS не совпадает с вычисленным содержимым — некорректный совмещённый файл не может быть проигнорирован"
else
  printf '%s\n' "$sums_expected" > "$ARTIFACTS_DIR/SHA256SUMS"
  actual_count=$((actual_count + 1))
fi
expected_files="$expected_files SHA256SUMS"
expected_count=$((expected_count + 1))
[ "$actual_count" -eq "$expected_count" ] \
  || fail "ожидалось $expected_count файлов (28 ассетов + SHA256SUMS), найдено $actual_count"
echo "Шаг 1.5: SHA256SUMS (14 архивов, LF, два пробела) сгенерирован/проверен."

# === Local file checks and Cargo source verification (before gh release operations) ===
# Source companion verification independently regenerates Cargo vendor data;
# Cargo may access the registry before any gh release operation.
python3 "$script_dir/source_companion.py" verify \
  --repo-root "$PWD" --artifacts-dir "$ARTIFACTS_DIR" --tag "$TAG" \
  --commit "${SOURCE_COMMIT:-}" \
  || fail "source companions are missing, incomplete, or not bound to this release checkout"

# Before the FIRST gh call, build a size manifest for ALL 29 local files
# (28 assets, including every .sha256, plus SHA256SUMS), so network steps do
# not depend on local stat.
sizes_json='{}'
for f in $expected_files; do
  p="$ARTIFACTS_DIR/$f"
  sz="$(stat -c%s "$p")" || fail "не удалось определить размер $f"
  sizes_json="$(printf '%s' "$sizes_json" | jq -c --arg n "$f" --argjson s "$sz" '. + {($n): $s}')"
done

shopt -u dotglob nullglob

# Asset names for jq, one per line.
# core_names_json: the 28 legacy assets every published release must still
# have (used for the published no-op check). names_json: the full 29-name
# upload/readback/attestation set including the combined SHA256SUMS.
core_names_json="$(printf '%s\n' $expected_files | grep -v -x 'SHA256SUMS' | jq -Rn '[inputs]')"
names_json="$(printf '%s\n' $expected_files | jq -Rn '[inputs]')"

# === Step 2: read-only — remote release state (through gh only) ===

releases_json="$(gh api --paginate --slurp "repos/$REMOTE_REPO/releases?per_page=100")" \
  || fail "не удалось получить список релизов (gh api); сеть/API недоступна — повторите запуск"

state="$(printf '%s' "$releases_json" | jq -r --arg tag "$TAG" '
  (if type != "array" then error("ожидался массив релизов или страниц")
   elif all(.[]; type == "array") then (add // [])
   elif all(.[]; type == "object") then .
   else error("неверная структура списка релизов") end)
  | if all(.[]; type == "object"
      and (.tag_name | type) == "string"
      and (.draft | type) == "boolean"
      and (.prerelease | type) == "boolean"
      and (.id | type) == "number" and .id > 0)
    then . else error("неверная структура объекта релиза") end
  | map(select(.tag_name == $tag))
  | if length == 0 then "absent"
    elif length > 1 then "ambiguous"
    elif (.[0].draft | type) != "boolean"
      or (.[0].prerelease | type) != "boolean"
      or ((.[0].id // 0) | type) != "number"
      or (.[0].id // 0) <= 0 then "invalid-type"
    elif .[0].draft then "draft"
    else "published"
    end
')" || fail "не удалось разобрать ответ GitHub API (jq)"
case "$state" in
  absent|draft|published) : ;;
  ambiguous) fail "на remote найдено несколько релизов с тегом $TAG — состояние неоднозначно" ;;
  invalid-type) fail "поля release для $TAG имеют неверные типы (draft/prerelease не boolean или id не число>0)" ;;
  *) fail "неожиданное состояние релиза: '$state'" ;;
esac

# === Шаг 2.5: сверка remote-коммита тега с SOURCE_COMMIT ===
[[ "${SOURCE_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]] || fail "SOURCE_COMMIT не задан или не является полным 40-hex SHA"
# commits/refs/tags/<tag> сам снимает annotated-тег до коммита (peel),
# поэтому достаточно сравнить .sha.
verify_tag_commit() {
  local remote_sha
  remote_sha="$(gh api "repos/$REMOTE_REPO/commits/refs/tags/$TAG" --jq .sha)" \
    || fail "не удалось получить коммит тега $TAG на remote (gh api commits/refs/tags)"
  [ "$remote_sha" = "$SOURCE_COMMIT" ] \
    || fail "тег $TAG на remote указывает на '$remote_sha', а не на SOURCE_COMMIT=$SOURCE_COMMIT"
}
verify_tag_commit

# ID релиза по тегу — ТОЛЬКО из пагинированного списка (by-tag GET не
# возвращает draft'ов). Ожидается ровно один draft с этим тегом.
id_of_draft_from_list() {
  printf '%s' "$releases_json" | jq -r --arg tag "$TAG" '
    (if (type == "array") and ((.[0]? // null | type) == "array") then flatten else . end)
    | map(select(.tag_name == $tag))
    | if length != 1 then error("ожидался ровно один релиз с тегом") else .[0] end
    | if (.draft | type) != "boolean" or .draft != true
        or (.id | type) != "number" or .id <= 0
      then error("релиз не является валидным draft") else .id end
  ' || fail "не удалось извлечь ID draft-релиза из списка"
}

# The releases list lags behind `gh release create`: re-read it while the new
# draft is still missing. Sets releases_json, so never call it in a subshell.
list_new_draft() {
  local delay
  for delay in ${PUBLISH_LIST_DELAYS:-2 4 8 16 32} last; do
    releases_json="$(gh api --paginate --slurp "repos/$REMOTE_REPO/releases?per_page=100")" \
      || fail "не удалось обновить список релизов после create"
    if printf '%s' "$releases_json" \
      | jq -e --arg tag "$TAG" 'flatten | any(.[]; .tag_name == $tag)' >/dev/null
    then
      return 0
    fi
    [ "$delay" = last ] || sleep "$delay"
  done
}

# === Preflight: exit после read-only проверок (published идёт дальше в no-op) ===
if [ "$PREFLIGHT" = "true" ] && [ "$state" != "published" ]; then
  {
    echo 'subjects<<EOF'
    for f in $expected_files; do printf '%s/%s\n' "$ARTIFACTS_DIR" "$f"; done
    echo 'EOF'
  } >> "${GITHUB_OUTPUT:-/dev/stdout}"
  exit 0
fi

# === Общая проверка ассетов по ответу API ===
# For EACH of the 29 expected names: exactly one asset, .size is a number > 0,
# and .state == "uploaded". Argument: report (JSON release, stdin).
# Output: list of "bad" names (empty string means everything is valid).
check_assets() {
  local report="$1" asset_names="$2"
  printf '%s' "$report" | jq -r --argjson names "$asset_names" '
    [.assets[]?] as $assets
    | [ $names[] as $n
        | ([$assets[] | select(.name == $n)]) as $m
        | select(
            ($m | length) != 1
            or (($m[0].size // null) | type) != "number"
            or ($m[0].size // 0) <= 0
            or (($m[0].state // "") != "uploaded"))
        | $n ]
    | join(", ")
  ' || fail "не удалось проверить ассеты (jq)"
}

check_draft_names() {
  local report="$1" names="$2" exact="$3"
  printf '%s' "$report" | jq -r --argjson names "$names" --arg exact "$exact" '
    if ((.assets // []) | type) != "array" then error("assets is not an array") else
      [.assets[] | .name] as $actual
      | [$actual[] as $n | select(($names | index($n)) == null) | $n] as $unexpected
      | if any(.assets[]; (.name | type) != "string") then "draft contains an asset without a string name"
        elif ($actual | length) != ($actual | unique | length) then "draft contains duplicate asset names"
        elif ($unexpected | length) > 0 then "draft contains unexpected asset names: " + ($unexpected | join(", "))
        elif $exact == "true" and (($actual | sort) != ($names | sort)) then "draft asset inventory is incomplete"
        else "" end
    end
  ' || fail "не удалось проверить точный список имён ассетов (jq)"
}

# For a DRAFT after upload, each asset's API size must match the local file
# size in bytes (not used for published releases because rebuilds are
# nondeterministic).
# Arguments: report (JSON release, stdin) and sizes_json (manifest of all 29
# files, including .sha256 and SHA256SUMS).
check_asset_sizes() {
  local report="$1" sizes_json="$2"
  printf '%s' "$report" | jq -r --argjson sizes "$sizes_json" '
    [ ($sizes | keys[]) as $n
      | ([.assets[]? | select(.name == $n)][0].size) as $s
      | select(($sizes[$n] // -1) != $s) | $n ]
    | if length == 0 then ""
      else "размеры не совпали: " + join(", ") end
  ' || fail "не удалось сверить размеры ассетов (jq)"
}

# === Step 3: draft branch — upload the 29 assets (28 + SHA256SUMS) and publish ===

# Узкая проверка state релиза перед мутацией/после неё (НЕ атомарная защита
# от любых внешних гонок). Аргументы: report (stdin) и ожидаемый числовой id.
# Typed-предикаты: id/tag/draft=false/prerelease=JSON boolean. Любой сбой — fail.
verify_release_obj() {
  local report="$1" expected_id="$2" pre_json
  if [ "$PRERELEASE" = "true" ]; then pre_json=true; else pre_json=false; fi
  printf '%s' "$report" | jq -e --argjson id "$expected_id" --arg tag "$TAG" --argjson pre "$pre_json" '
    .id == $id and .tag_name == $tag
    and (.draft | type) == "boolean" and .draft == false
    and (.prerelease | type) == "boolean" and .prerelease == $pre
  ' >/dev/null || fail "проверка релиза не пройдена (id/tag/draft=false/prerelease=$pre_json)"
}

upload_and_publish() {
  local release_id="$1" report bad
  # Числовой ID проверяем ДО любых URL-мутаций.
  expr "$release_id" : '[0-9]\{1,\}$' >/dev/null || fail "некорректный числовой ID релиза: '$release_id'"

  # Отдельный GET целевого релиза: не доверяем объекту из списка — он мог
  # устареть (например, релиз уже опубликован другой гонкой).
  report="$(gh api "repos/$REMOTE_REPO/releases/$release_id")" \
    || fail "не удалось перечитать релиз перед загрузкой ассетов"
  # До загрузки требуется именно draft; опубликованный релиз не изменяем.
  printf '%s' "$report" | jq -e --argjson id "$release_id" --arg tag "$TAG" '
    .id == $id and .tag_name == $tag and (.draft | type) == "boolean" and .draft == true
    and (.prerelease | type) == "boolean"
  ' >/dev/null || fail "перед upload релиз не является draft с ожидаемым id/tag — прерываем БЕЗ загрузки"

  # Existing partial drafts may be resumed, but unknown/duplicate names are unsafe.
  bad="$(check_draft_names "$report" "$names_json" false)"
  [ -z "$bad" ] || fail "перед upload: $bad — мутации запрещены"

  for f in $expected_files; do
    gh release upload "$TAG" "$ARTIFACTS_DIR/$f" --clobber --repo "$REMOTE_REPO" \
      || fail "не удалось загрузить ассет $f (релиз остался в draft, latest не изменён)"
  done

  report="$(gh api "repos/$REMOTE_REPO/releases/$release_id")" \
    || fail "не удалось перечитать релиз после загрузки ассетов"
  # Повторная state-проверка после загрузки: всё ещё наш draft с тем же id/tag.
  printf '%s' "$report" | jq -e --argjson id "$release_id" --arg tag "$TAG" '
    .id == $id and .tag_name == $tag and (.draft | type) == "boolean" and .draft == true
    and (.prerelease | type) == "boolean"
  ' >/dev/null || fail "после загрузки релиз не является draft с ожидаемым id/tag"
  bad="$(check_draft_names "$report" "$names_json" true)"
  [ -z "$bad" ] || fail "проверка точного инвентаря ассетов не пройдена: $bad (релиз остался в draft, latest не изменён)"
  bad="$(check_assets "$report" "$names_json")"
  [ -z "$bad" ] || fail "проверка ассетов не пройдена: $bad (релиз остался в draft, latest не изменён)"
  bad="$(check_asset_sizes "$report" "$sizes_json")"
  [ -z "$bad" ] || fail "сверка размеров ассетов не пройдена: $bad (релиз остался в draft, latest не изменён)"

  # Непосредственно перед публикацией: remote-тег ВСЁ ЕЩЁ указывает на
  # SOURCE_COMMIT (мог быть передвинут внешней гонкой во время upload).
  verify_tag_commit

  # PATCH: make_latest — STRING enum по GitHub REST; draft/prerelease — JSON boolean.
  # Для prerelease используем "false" (не в /releases/latest), для stable — "legacy"
  # (latest = новейший stable по правилам GitHub).
  if [ "$PRERELEASE" = "true" ]; then
    body='{"draft": false, "prerelease": true, "make_latest": "false"}'
  else
    body='{"draft": false, "prerelease": false, "make_latest": "legacy"}'
  fi
  printf '%s' "$body" | gh api --method PATCH "repos/$REMOTE_REPO/releases/$release_id" --input - \
    || fail "PATCH публикации не удался; НЕ утверждаем, что релиз остался draft — сервер мог применить изменение до сбоя сети; безопасный повторный запуск распознает published и сделает no-op"

  # Readback: the server must confirm draft=false, class, and all 29 assets.
  report="$(gh api "repos/$REMOTE_REPO/releases/$release_id")" \
    || fail "не удалось перечитать релиз после PATCH"
  # Typed-сравнение через jq (не shell-текст): id/tag/draft=false/prerelease.
  verify_release_obj "$report" "$release_id"
  bad="$(check_draft_names "$report" "$names_json" true)"
  [ -z "$bad" ] || fail "PATCH readback: точный инвентарь ассетов не пройден: $bad"
  bad="$(check_assets "$report" "$names_json")"
  [ -z "$bad" ] || fail "readback: проверка ассетов не пройдена: $bad"
  bad="$(check_asset_sizes "$report" "$sizes_json")"
  [ -z "$bad" ] || fail "readback: сверка размеров ассетов не пройдена: $bad"
}

case "$state" in
  published)
    info="$(printf '%s' "$releases_json" | jq -c --arg tag "$TAG" '
      (if (type == "array") and ((.[0]? // null | type) == "array") then flatten else . end)
      | map(select(.tag_name == $tag))[0]')"
    # For the 7-target manifest, require the complete set of binaries,
    # source companions, and checksums.
    # Старые 4-target релизы неотличимы от частичной загрузки нового комплекта;
    # безопаснее отказать, чем принимать их по числу или составу ассетов.
    bad="$(check_assets "$info" "$core_names_json")"
    [ -z "$bad" ] || fail "релиз $TAG уже PUBLISHED, но ассеты неполны/невалидны: $bad; перезапись/удаление запрещены — исправьте вручную"
    # Already-published LEGACY releases (28 assets, no combined SHA256SUMS)
    # remain a no-op — absence of SHA256SUMS is the only tolerated deviation.
    # If a SHA256SUMS asset IS present, it must be a single valid asset; a
    # malformed present combined file cannot be ignored.
    combined_count="$(printf '%s' "$info" | jq '[.assets[]? | select(.name == "SHA256SUMS")] | length')" \
      || fail "не удалось проверить наличие ассета SHA256SUMS (jq)"
    case "$combined_count" in
      0) : ;;
      1)
        bad="$(check_assets "$info" "$names_json")"
        [ -z "$bad" ] || fail "релиз $TAG уже PUBLISHED и содержит некорректный ассет SHA256SUMS: $bad — исправьте вручную"
        ;;
      *) fail "ассет SHA256SUMS встречается $combined_count раз в опубликованном релизе $TAG — неоднозначно, мутации запрещены" ;;
    esac
    is_pre="$(printf '%s' "$info" | jq -r '.prerelease | tostring')" || fail "jq: prerelease"
    [ "$is_pre" = "$PRERELEASE" ] || fail "класс prerelease релиза ($is_pre) не совпадает с тегом ($PRERELEASE) — мутации запрещены"
    # Размеры при published намеренно НЕ сверяем с локальным rebuild (недетерминизм).
    echo "Релиз $TAG уже полностью опубликован с корректным набором ассетов — no-op, изменений не требуется."
    exit 0
    ;;

  absent)
    # Тег должен существовать на remote: --verify-tag заставит gh отказаться
    # создавать релиз по несуществующему тегу. Тег сами НЕ создаём.
    gh release create "$TAG" --draft --verify-tag --repo "$REMOTE_REPO" \
      --title "tor-socks5 $TAG" \
      --notes "tor-socks5 $TAG. Source and license/notice material: matching <target>-source.tar.gz companion; see .github/release/README.md in project.tar." \
      || fail "не удалось создать draft release (существует ли тег $TAG на remote?)"
    # Обновляем пагинированный список и берём ID нового draft ИЗ НЕГО
    # (by-tag GET не используется: он не отдаёт draft'ов).
    list_new_draft
    release_id="$(id_of_draft_from_list)"
    upload_and_publish "$release_id"
    ;;

  draft)
    release_id="$(id_of_draft_from_list)"
    upload_and_publish "$release_id"
    ;;
esac

echo "Готово: релиз $TAG опубликован (prerelease=$PRERELEASE)."
