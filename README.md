# OOMProtector

## Описание

Настройка приоритетов системных служб при нехватке оперативной памяти через systemd drop-in. Проверяет фактические параметры процессов и поддерживает применение без перезапуска служб.

Поддерживаемые системы: Linux; root, systemd, Python 3.

## Установка

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/OOMProtector/main/OOMProtector.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s")'
```

## Настройка

- **Дополнительные службы:** имена служб через пробел или Enter для пропуска.
- **OOMScoreAdjust:** от −1000 до 1000 (по умолчанию −500); меньшее значение повышает защиту от OOM ядра.
- **ManagedOOMPreference:** при поддержке `none` — обычный приоритет, `avoid` — избегать выбора, `omit` — исключить кандидата для oomd при соблюдении условий.
- **Применение:** на лету без перезапуска или с перезапуском служб.

## Удаление

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/OOMProtector/main/OOMProtector.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s") --uninstall'
```

## Файлы и службы

| Путь | Назначение |
|---|---|
| `/etc/systemd/system/ИМЯ.service.d/oomprotector.conf` | Управляемые параметры службы |
| `/etc/systemd/system/ИМЯ.service.d/zz-oomprotector.conf` | Дополнительный управляемый drop-in |
| `/var/backups/oomprotector/` | Временные снимки конфигурации |

## Диагностика

```bash
# Фактические настройки OOM службы x-ui
systemctl show -p OOMScoreAdjust -p ManagedOOMPreference x-ui.service

# Конфигурация службы и drop-in
systemctl cat x-ui.service
```
