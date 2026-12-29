# Релиз v0.1.0-beta.4 — опубликован

Состояние на 2026-12-28: **релиз вышел**. Ничего делать не нужно, кроме отзыва токена.

- Релиз: https://github.com/keelspar/vault/releases/tag/v0.1.0-beta.4 (prerelease, 20 файлов)
- Крейт: `keelspar 0.1.0-beta.4` на crates.io
- Тег: `v0.1.0-beta.4` → коммит `715d744`
- `main`: см. `git log` — сверху правки конвейера после релиза

## Что проверено (не на слово, а запуском)

| Проверка | Результат |
|---|---|
| CI на `main` (Ubuntu, Windows, macOS) | зелёный: 110 тестов, clippy, fmt, `cargo audit`, MSRV 1.88.0, окно на трёх ОС |
| Сборка релиза, 5 целей | все 5 архивов + 5 «голых» бинарников + 5 окон |
| `SHA256SUMS.sig` | `openssl pkeyutl -verify` → `Signature Verified Successfully` |
| Контрольная сумма скачанного архива | `sha256sum -c` → OK |
| Скачанный бинарник | `ksv 0.1.0-beta.4`, `--selftest` → ok |
| `ksv self-update --check` из релизного бинарника | `ksv 0.1.0-beta.4 is up to date` |
| crates.io | `0.1.0-beta.4` последняя |

## Что было сломано и исправлено по дороге

1. **Окно не компилировалось** (`E0283`, `.into()` на строковом литерале) — локально не
   проверялось из-за 2 ГБ RAM, поймал job `gui` на трёх ОС. Исправлено, теперь окно
   собирается на Ubuntu, Windows и macOS.
2. **`cargo audit`**: `zbus 5.19.0`, RUSTSEC-2026-0724 (свежий, от 26.12). Обновлён до 5.19.1.
3. **macOS-раннеры**: второй macOS-job стоял в очереди и отменялся через 15 минут
   («not acquired by Runner of type hosted»), три прогона подряд. Причина: аккаунту доступен
   один hosted macOS-раннер за раз. Лечение: отдельный job с `max-parallel: 1`, arm64
   собирается кроссом на Intel-образе; `--selftest` на кросс-цели отключён флагом матрицы.
   Проверено зондом: переиспользование шагов через YAML-anchor GitHub принимает.

## За тобой

1. **Отозвать токен**: Settings → Developer settings → Personal access tokens → `ksv-release` → Revoke.
2. GitHub Desktop → **Fetch origin → Pull**, чтобы локальная копия догнала `main`.
3. По желанию: Wiki → «Create the first page» — после этого залью туда 17 страниц из `docs/`
   (в `docs/` уже лежат `_Sidebar.md` и `_Footer.md` под вики).
4. Посмотреть релиз глазами: https://github.com/keelspar/vault/releases/tag/v0.1.0-beta.4
