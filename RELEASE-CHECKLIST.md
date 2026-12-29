# Релиз v0.1.0 — в работе

Состояние на 2026-12-26: **тег режется, релиз собирается**. Это первый релиз не-бета:
`0.1.0` без суффикса, поэтому GitHub пометит его как Latest, а не как prerelease.

- Тег: `v0.1.0` → коммит `chore(release): 0.1.0`
- CLI и окно — отдельные архивы, как и раньше
- Крейт на crates.io **не публикуется** в этом проходе (публикация — отдельное решение)

## Что обещано в 0.1.0

| | |
|---|---|
| Контейнеры KSV1 | стабильны, формат не менялся с beta.3 |
| CLI (`seal open verify inspect repair shred armor dearmor`) | стабилен, коды выхода те же |
| `--ksv2`, получатели, `verify/repair/shred` на KSV2 | **эксперимент**: раскладка может измениться до 0.2.0 |
| Окно | собирается и проходит `--selftest` на трёх ОС; нет `repair`/`shred`/получателей |

## Что проверено до тега

| Проверка | Результат |
|---|---|
| CI на `main` (`4ea69d5`) | зелёный: 122 lib + 44 CLI + 6 vectors, clippy `-D warnings` (lib и окно), audit, MSRV 1.88, окно на Ubuntu и Windows |
| `ksv --selftest`, `--version` | см. ниже |
| Версия в `Cargo.toml` / `Cargo.lock` / `docs/ksv.1` / `CITATION.cff` | `0.1.0` |
| Документация и упаковка | ссылки переведены с `0.1.0-beta.4` на `0.1.0` |

## После сборки релиза

1. Скачать `SHA256SUMS` + `.sig`, проверить подпись ключом из репозитория.
2. Скачать linux-архив, `sha256sum -c`, запустить `--version` и `--selftest`.
3. Проверить `ksv self-update --check` из релизного бинарника.
4. Вписать настоящие `sha256` в `packaging/homebrew/ksv.rb`, `packaging/scoop/ksv.json`,
   `packaging/winget/keelspar.ksv.yaml` (сейчас там заглушки `<sha256>`).
5. Убедиться, что релиз помечен **Latest**, а не pre-release.

## За тобой

1. Отозвать токен: Settings → Developer settings → Personal access tokens → Revoke.
2. GitHub Desktop → Fetch origin → Pull.
