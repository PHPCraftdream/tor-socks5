#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stub `curl` для offline-тестов install.sh.

Ставится harness'ом (fixtures.make_fakebin) в начало PATH ПОД ИМЕНЕМ `curl`
(shebang переписывается на системный python3). Production install.sh не
меняется — он вызывает обычный curl.

Сценарий: JSON в env TORSOCKS_CURL_SCENARIO:
  owner/repo/tag        — репозиторий и тег latest (v9.8.7, не Cargo-тег)
  latest_final_url      — что вернуть в -w '%{url_effective}' для /releases/latest
  latest_exit           — код выхода для /releases/latest (сетевой сбой)
  base_url              — альтернативная (--base-url) ПЛОСКАЯ база: имя
                          ассета = всё после `base_url/` (без тега в пути)
  files                 — {имя ассета: путь к файлу с байтами на диске}
  fail_download         — имя ассета, при скачивании которого выйти с ошибкой
  fail_status           — {имя ассета: HTTP-статус, например 404 или 500}
  fail_exit             — {имя ассета: код curl для сетевой/TLS-ошибки}
  allow_http            — разрешить (только) plain-http:// URL (--base-url http)

Журнал: каждая строка TORSOCKS_CURL_LOG — JSON
{argv, url, out, proto_ok, write_out, http_status}. Тесты ассертят
ФАКТИЧЕСКИЕ argv/URI/число запросов и флаги --proto '=https' /
--proto-redir '=https' для https-запросов (http-запросы логируются
с фактическими флагами); точный набор -sSL/-f НЕ фиксируется.

Контракт статусов (согласован с production, curl БЕЗ -f): HTTP-статус
кодируется ТОЛЬКО через -w '%{http_code}' (успех — 200; HTTP-отказ из
fail_status — сам статус; транспортный сбой — 000), exit code при
HTTP-отказе — 0, как у реального curl без -f. install.sh обязан
различать 200/404 по выводу -w: 404 — единственное допустимое условие
fallback на .sha256, прочие статусы и сетевые сбои — hard failure.
Порядок по умолчанию: archive → SHA256SUMS → (.sha256 только при 404).
"""

import json
import os
import sys


def main():
    scen_path = os.environ["TORSOCKS_CURL_SCENARIO"]
    log_path = os.environ["TORSOCKS_CURL_LOG"]
    argv = list(sys.argv[1:])
    with open(scen_path, "r", encoding="utf-8") as f:
        scen = json.load(f)

    rec = {"argv": argv}

    def arg_of(flag):
        return argv[argv.index(flag) + 1] if flag in argv else None

    rec["proto_ok"] = (arg_of("--proto") == "=https"
                       and arg_of("--proto-redir") == "=https")
    write_out = arg_of("-w") or ""
    rec["write_out"] = write_out

    def emit_status(status):
        # curl без -f печатает write-out ВСЕГДА, включая HTTP-отказы;
        # %{http_code} раскрывается в код ответа (транспортный сбой — 000)
        if "%{http_code}" in write_out:
            sys.stdout.write(status)

    def emit(status):
        rec["http_status"] = status
        append()
        emit_status(status)

    out_path = None
    if "-o" in argv:
        out_path = argv[argv.index("-o") + 1]
    url = argv[-1]
    rec["url"] = url
    rec["out"] = out_path

    def append():
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    if url.startswith("https://"):
        if not rec["proto_ok"]:
            rec["error"] = "для https ожидается --proto/--proto-redir '=https'"
            append()
            sys.exit(6)
    elif url.startswith("http://"):
        if not scen.get("allow_http"):
            rec["error"] = "http:// не разрешён сценарием (allow_http)"
            append()
            sys.exit(6)
    else:
        rec["error"] = "неожидаемая схема URL (ожидается https:// или http://)"
        append()
        sys.exit(6)

    latest = "https://github.com/%s/%s/releases/latest" % (scen["owner"], scen["repo"])
    if url == latest:
        append()
        if int(scen.get("latest_exit", 0)) != 0:
            emit_status("000")
            sys.exit(int(scen["latest_exit"]))
        # curl -w печатает формат без перевода строки
        sys.stdout.write(scen["latest_final_url"])
        return

    # Базы download-URL: GitHub-каноническая (<base>/<tag>/<asset>) и
    # опциональная ПЛОСКАЯ из --base-url (<base>/<asset>).
    bases = [("https://github.com/%s/%s/releases/download/"
              % (scen["owner"], scen["repo"]), False)]
    if scen.get("base_url"):
        bases.append((scen["base_url"].rstrip("/") + "/", True))
    name = None
    for prefix, flat in bases:
        if not url.startswith(prefix):
            continue
        rest = url[len(prefix):]
        if flat:
            if rest and "/" not in rest:
                name = rest
            break
        tag_part, sep, asset = rest.partition("/")
        if sep and asset:
            name = asset
        break
    if name is None:
        rec["error"] = "неожидаемый URL (не перехвачен сценарий)"
        append()
        sys.exit(3)

    if not out_path:
        rec["error"] = "нет -o для download URL"
        append()
        sys.exit(3)
    if scen.get("fail_download") == name:
        emit("000")
        sys.exit(22)
    if name in scen.get("fail_status", {}):
        emit(str(scen["fail_status"][name]))
        # как реальный curl без -f: HTTP-отказ НЕ меняет exit code;
        # install.sh обязан детектить статус через вывод -w
        sys.exit(0)
    if name in scen.get("fail_exit", {}):
        emit("000")
        sys.exit(int(scen["fail_exit"][name]))
    files = scen.get("files", {})
    if name not in files:
        emit("404")
        sys.exit(0)
    with open(files[name], "rb") as f:
        data = f.read()
    with open(out_path, "wb") as f:
        f.write(data)
    emit("200")
    return


if __name__ == "__main__":
    main()
