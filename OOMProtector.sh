#!/bin/bash
# OOMProtector: безопасное управление OOM-приоритетом служб systemd.
# Python используется для атомарных файловых операций и безопасной работы с /proc.
if [ "$EUID" -ne 0 ]; then printf '[ERROR] Запустите от имени root.\n' >&2; exit 1; fi
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if ! command -v python3 >/dev/null 2>&1 && [[ $# == 0 ]]; then
    printf '[INFO] Установка Python 3...\n'
    if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 || exit 1
    elif command -v dnf >/dev/null; then dnf -y install python3 || exit 1
    else printf '[ERROR] Установите Python 3 штатным способом.\n' >&2; exit 1; fi
fi
command -v python3 >/dev/null 2>&1 || { echo 'Не найден python3. Установите: apt install python3' >&2; exit 1; }
exec python3 - "$@" 3<&0 <<'PY'
import errno
import fcntl
import glob
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path('/etc/systemd/system')
PROC = Path('/proc')
LOCK = Path('/run/lock/oomprotector.lock')
NAME = 'oomprotector.conf'
LATE = 'zz-oomprotector.conf'
LEGACY = 'oom.conf'
MARKER = '# Managed by OOMProtector'
DEFAULT_ADJ = -500
DEFAULT_UNITS = 'systemd-resolved docker containerd x-ui caddy nginx fail2ban subpage-server ssh sshd'.split()
NAME_RE = re.compile(r'(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2})+\.service\Z')
ADJ_RE = re.compile(r'-?[0-9]{1,4}\Z')
COUNTS = dict(ok=0, skip=0, fail=0)
PENDING_BACKUPS = set()
JOURNAL_ROOT = Path('/var/backups/oomprotector')
JOURNAL_DIR = None


def emit(kind, message):
    colors = {'info': ('36', 'INFO'), 'ok': ('32', 'OK'), 'skip': ('33', 'WARN'), 'fail': ('31', 'ERROR')}
    color, mark = colors[kind]
    if kind in COUNTS:
        COUNTS[kind] += 1
    stream = sys.stderr if kind == 'fail' else sys.stdout
    colored = stream.isatty() and os.environ.get('TERM', 'dumb') != 'dumb' and 'NO_COLOR' not in os.environ
    prefix = f'\033[1;{color}m[{mark}]\033[0m' if colored else f'[{mark}]'
    print(f'{prefix} {message}', file=stream, flush=True)


def ask(prompt):
    print(prompt, end='', flush=True)
    line = INPUT.readline()
    if not line:
        raise RuntimeError('Ввод прерван')
    return line.strip()


def ctl(*args, check=True):
    p = subprocess.run(['systemctl', *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, errors='replace', env={**os.environ, 'LC_ALL': 'C'})
    if check and p.returncode:
        raise RuntimeError(f'systemctl {" ".join(args)}: {p.stderr.strip() or p.stdout.strip() or p.returncode}')
    return p


def props(unit, *names):
    p = ctl('show', '--all', *['--property=' + n for n in names], '--', unit)
    result = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
    return result


def valid_name(s):
    return bool(NAME_RE.fullmatch(s)) and not s.startswith(('-', '.')) and len(os.fsencode(s)) <= 255


def canonical(name):
    name = name if name.endswith('.service') else name + '.service'
    if not valid_name(name):
        raise ValueError(f'Некорректное имя службы: {name}')
    reply = ctl('show', '--all', '--property=Id', '--property=LoadState', '--', name, check=False)
    p = dict(line.split('=', 1) for line in reply.stdout.splitlines() if '=' in line)
    if p.get('LoadState') in ('not-found', 'masked'):
        return None
    if reply.returncode or p.get('LoadState') != 'loaded':
        raise RuntimeError(f'{name}: не удалось определить состояние службы ({reply.stderr.strip() or p.get("LoadState", "неизвестно")})')
    u = p.get('Id', '')
    if not valid_name(u):
        raise RuntimeError(f'Некорректный Id службы: {u}')
    return u


def safe_dir(path, create=False):
    if path.parent != BASE or not path.name.endswith('.service.d') or not valid_name(path.name[:-2]):
        raise RuntimeError(f'Небезопасный каталог: {path}')
    if not BASE.is_dir() or BASE.is_symlink():
        raise RuntimeError(f'Небезопасный базовый каталог: {BASE}')
    if not os.path.lexists(path):
        if create:
            path.mkdir(mode=0o755)
            path.chmod(0o755)
        else:
            return False
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError(f'Небезопасный каталог: {path}')
    return True


def safe_file(path):
    if not safe_dir(path.parent):
        return False
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError(f'Небезопасный файл (ссылка, права или владелец): {path}')
    return True


def owned_legacy(path):
    return safe_file(path) and MARKER.encode() in path.read_bytes().splitlines()[:1]


def legacy_check(path):
    # Не удаляем добавленные вручную директивы даже при наличии старого маркера.
    for line in path.read_text(errors='strict').splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')) or line == '[Service]':
            continue
        if re.fullmatch(r'OOMScoreAdjust\s*=\s*-?\d+', line) or re.fullmatch(r'ManagedOOMPreference\s*=\s*(none|avoid|omit)', line):
            continue
        raise RuntimeError(f'В старом {path} есть посторонняя директива: {line}; автоматическая миграция остановлена')


def discover():
    found = {}
    for d in sorted(BASE.glob('*.service.d')):
        u = d.name[:-2]
        if not valid_name(u):
            continue
        # Чужие каталоги со ссылками не трогаем, но наличие собственного файла там не скрываем.
        paths = [d / NAME, d / LATE, d / LEGACY]
        if not any(os.path.lexists(p) for p in paths):
            continue
        if d.is_symlink():
            # Не считаем обычный чужой oom.conf признаком установки.
            if any(os.path.lexists(p) for p in paths[:2]):
                raise RuntimeError(f'Небезопасный каталог OOMProtector: {d}')
            continue
        managed = []
        for p in paths[:2]:
            if os.path.lexists(p):
                if not owned_legacy(p):
                    raise RuntimeError(f'Не подтверждена принадлежность drop-in: {p}')
                legacy_check(p)
                managed.append(p)
        old = paths[2]
        if os.path.lexists(old) and not old.is_symlink() and old.is_file():
            # Не считаем чужой oom.conf объектом OOMProtector и не проверяем его права.
            with old.open('rb') as f:
                first = f.readline(4096).rstrip(b'\r\n')
            if first == MARKER.encode() and owned_legacy(old):
                managed.append(old)
        if managed:
            found[u] = managed
    return found


def journal_dir(path):
    for p in (path,*path.parents):
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise RuntimeError(f'Небезопасный каталог журнала: {p}')


def journal_file(path):
    journal_dir(path.parent)
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022:
        raise RuntimeError(f'Небезопасный файл журнала: {path}')


def journal_sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def journal_snapshot(path,backup):
    global JOURNAL_DIR
    if JOURNAL_DIR is None:
        journal_dir(JOURNAL_ROOT.parent)
        if not os.path.lexists(JOURNAL_ROOT): JOURNAL_ROOT.mkdir(mode=0o700)
        journal_dir(JOURNAL_ROOT)
        JOURNAL_DIR=Path(tempfile.mkdtemp(prefix='operation.',dir=JOURNAL_ROOT))
        journal_sync(JOURNAL_DIR); journal_sync(JOURNAL_ROOT)
    if backup is not None:
        with backup.open('rb') as f: os.fsync(f.fileno())
        journal_sync(backup.parent)
    manifest=JOURNAL_DIR/'manifest.jsonl'
    if os.path.lexists(manifest): journal_file(manifest)
    with manifest.open('a') as f:
        f.write(json.dumps({'path':str(path),'backup':str(backup) if backup else None},ensure_ascii=False)+'\n')
        f.flush(); os.fsync(f.fileno())
    journal_sync(JOURNAL_DIR)


def journal_finish(uninstall=False):
    if not os.path.lexists(JOURNAL_ROOT): return
    journal_dir(JOURNAL_ROOT)
    dirs=[JOURNAL_DIR] if JOURNAL_DIR is not None else []
    if uninstall:
        dirs.extend(d for d in JOURNAL_ROOT.glob('operation.????????') if d!=JOURNAL_DIR)
    for d in dirs:
        journal_dir(d)
        files=list(d.iterdir())
        if any(p.name != 'manifest.jsonl' for p in files):
            raise RuntimeError(f'Неизвестный файл в журнале {d}')
        for p in files: journal_file(p)
        for p in files: p.unlink()
        d.rmdir()
    try: JOURNAL_ROOT.rmdir()
    except OSError: pass


class Transaction:
    def __init__(self):
        self.saved = {}
        self.dirs = set()

    def snapshot(self, path):
        if path in self.saved:
            return
        if safe_file(path):
            fd, filename = tempfile.mkstemp(prefix=path.name + '.bak.', dir=path.parent)
            os.close(fd)
            backup = Path(filename)
            try:
                shutil.copy2(path, backup)
                st = path.stat()
                os.chown(backup, st.st_uid, st.st_gid)
                os.chmod(backup, stat.S_IMODE(st.st_mode))
            except BaseException:
                backup.unlink(missing_ok=True)
                raise
            self.saved[path] = backup
            PENDING_BACKUPS.add(backup)
            emit('info', f'Резервная копия: {backup}')
        else:
            self.saved[path] = None
        journal_snapshot(path,self.saved[path])

    @staticmethod
    def replace(path, data, source=None):
        safe_dir(path.parent, create=True)
        safe_file(path)
        fd, filename = tempfile.mkstemp(prefix='.' + path.name + '.tmp.', dir=path.parent)
        tmp = Path(filename)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if source is not None:
                st = source.stat()
                os.chown(tmp, st.st_uid, st.st_gid)
                shutil.copystat(source, tmp)
            else:
                os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)

    def write(self, path, data, source=None):
        exists = safe_file(path)
        if exists and path.read_bytes() == data and (stat.S_IMODE(path.stat().st_mode) == (stat.S_IMODE(source.stat().st_mode) if source is not None else 0o644)) and (source is None or path.stat().st_gid == source.stat().st_gid):
            return False
        self.snapshot(path)
        if not path.parent.exists():
            self.dirs.add(path.parent)
        self.replace(path, data, source)
        return True

    def remove(self, path):
        if not safe_file(path):
            return False
        self.snapshot(path)
        path.unlink()
        return True

    def rollback(self):
        errors = []
        for path, backup in reversed(list(self.saved.items())):
            try:
                if backup is None:
                    if safe_file(path):
                        path.unlink()
                else:
                    self.replace(path, backup.read_bytes(), backup)
            except Exception as exc:
                errors.append(f'{path}: {exc}')
        for d in self.dirs:
            try:
                d.rmdir()
            except OSError:
                pass
        try:
            ctl('daemon-reload')
        except Exception as exc:
            errors.append(str(exc))
        if errors:
            emit('fail', 'Откат неполный: ' + '; '.join(errors))
        else:
            emit('info', 'Изменения конфигурации отменены; резервные копии сохранены.')


def restore_legacy(tx, path):
    if not owned_legacy(path):
        return
    legacy_check(path)
    backup = path.with_name(path.name + '.bak')
    if safe_file(backup) and not owned_legacy(backup):
        tx.write(path, backup.read_bytes(), backup)
        PENDING_BACKUPS.add(backup)
        emit('info', f'Восстановлен прежний ручной {path} из {backup}')
    else:
        tx.remove(path)
        emit('info', f'Старый drop-in удалён: {path}')


def effective(unit):
    p = props(unit, 'OOMScoreAdjust', 'ManagedOOMPreference')
    adj = p.get('OOMScoreAdjust', '')
    if not ADJ_RE.fullmatch(adj) or not -1000 <= int(adj) <= 1000:
        raise RuntimeError(f'{unit}: не удалось прочитать OOMScoreAdjust ({adj!r})')
    return int(adj), p.get('ManagedOOMPreference')


def matches(unit, adj, pref):
    a, p = effective(unit)
    return a == adj and (pref is None or p == pref)


def content(adj, pref):
    return (f'{MARKER}\n[Service]\nOOMScoreAdjust={adj}\n' +
            (f'ManagedOOMPreference={pref}\n' if pref is not None else '')).encode()


def config_install(units, old, adj, pref):
    tx = Transaction()
    try:
        # Сначала переносим все найденные старые конфиги, включая имена-алиасы.
        selected = set(units)
        for old_u, paths in old.items():
            if canonical(old_u) not in selected:
                continue
            for path in paths:
                if path.name == LEGACY:
                    restore_legacy(tx, path)
                elif old_u not in selected:
                    tx.remove(path)
        data = content(adj, pref)
        for u in units:
            d = BASE / (u + '.d')
            # Сохраняем более поздний выделенный файл при повторной установке.
            dst = d / LATE if safe_file(d / LATE) else d / NAME
            other = d / NAME if dst.name == LATE else d / LATE
            tx.write(dst, data)
            tx.remove(other)
        if tx.saved:
            ctl('daemon-reload')
        bad = [u for u in units if not matches(u, adj, pref)]
        if bad:
            for u in bad:
                d = BASE / (u + '.d')
                emit('info', f'{u}: конфликт drop-in; пробую более поздний выделенный {LATE}, чужие файлы не меняю')
                tx.write(d / LATE, data)
                tx.remove(d / NAME)
            ctl('daemon-reload')
        bad = [u for u in units if not matches(u, adj, pref)]
        if bad:
            for u in bad:
                emit('fail', f'{u}: конфликт не устранён (фактически {effective(u)}); systemctl cat {u}')
            raise RuntimeError('Не удалось подтвердить итоговую конфигурацию')
        for u in units:
            emit('ok', f'{u}: OOMScoreAdjust={adj}' + (f', ManagedOOMPreference={pref}' if pref is not None else ''))
    except BaseException:
        if tx.saved:
            tx.rollback()
        raise


def config_uninstall(old):
    tx = Transaction()
    units = set()
    try:
        for u, paths in old.items():
            actual = canonical(u)
            if actual:
                units.add(actual)
            for path in paths:
                if path.name == LEGACY:
                    restore_legacy(tx, path)
                else:
                    tx.remove(path)
                    emit('info', f'Удалён {path}')
        if tx.saved:
            ctl('daemon-reload')
        results = {u: effective(u) for u in sorted(units)}
        if discover():
            raise RuntimeError('Остались управляемые drop-in файлы')
        return results
    except BaseException:
        if tx.saved:
            tx.rollback()
        raise


def parse_cgroup(text):
    v2 = None
    for line in text.splitlines():
        parts = line.split(':', 2)
        if len(parts) != 3:
            continue
        num, controllers, path = parts
        if 'name=systemd' in controllers.split(','):
            return path
        if num == '0' and not controllers:
            v2 = path
    return v2


def belongs(path, group, delegated):
    if not path or not group or group == '/' or not group.startswith('/'):
        return False
    if path == group:
        return True
    if delegated:
        # .control создаётся systemd для служебных команд; остальные вложенные cgroup делегированы.
        return path == group + '/.control'
    return path.startswith(group + '/')


def fd_read(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), 'r') as f:
        return f.read()


def process_snapshot(group, delegated):
    result = set()
    for entry in PROC.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            cg = parse_cgroup((entry / 'cgroup').read_text())
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            # Без root-доступа к конкретному PID нельзя установить его принадлежность.
            raise RuntimeError(f'Нет доступа к cgroup процесса {entry.name}')
        if belongs(cg, group, delegated):
            result.add(int(entry.name))
    return result


def touch_process(pid, group, delegated, adj, write):
    # Дескриптор каталога /proc/PID не перенаправится на новый процесс при переиспользовании PID.
    try:
        fd = os.open(PROC / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not belongs(parse_cgroup(fd_read(fd, 'cgroup')), group, delegated):
                return None
            current = int(fd_read(fd, 'oom_score_adj').strip())
            if write and current != adj:
                # Повторно проверяем принадлежность перед записью.
                if not belongs(parse_cgroup(fd_read(fd, 'cgroup')), group, delegated):
                    return None
                w = os.open('oom_score_adj', os.O_WRONLY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    os.write(w, str(adj).encode() + b'\n')
                finally:
                    os.close(w)
                current = int(fd_read(fd, 'oom_score_adj').strip())
            if not belongs(parse_cgroup(fd_read(fd, 'cgroup')), group, delegated):
                return None
            return current
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise


def live(unit, adj, write=True):
    p = props(unit, 'ActiveState', 'ControlGroup', 'Delegate', 'MainPID')
    if p.get('ActiveState') != 'active':
        if p.get('ActiveState') in ('inactive', 'failed'):
            emit('skip', f'{unit}: не запущена; настройка действует при следующем запуске')
            return
        emit('fail', f'{unit}: переходное/неизвестное состояние {p.get("ActiveState")}; проверка процессов не завершена')
        return
    group = p.get('ControlGroup', '')
    if not group or group == '/':
        if p.get('MainPID') == '0':
            emit('skip', f'{unit}: нет работающих процессов')
            return
        emit('fail', f'{unit}: не определена безопасная cgroup'); return
    delegated = p.get('Delegate') != 'no' or unit in ('docker.service', 'containerd.service')
    if delegated:
        emit('info', f'{unit}: делегированные дочерние cgroup не изменяются')
    errors = {}
    try:
        if write:
            for _ in range(2):
                for pid in sorted(process_snapshot(group, delegated)):
                    try:
                        touch_process(pid, group, delegated, adj, True)
                    except (OSError, ValueError) as exc:
                        errors[pid] = str(exc)
        verified = 0
        bad = []
        final = process_snapshot(group, delegated)
        for pid in sorted(final):
            try:
                value = touch_process(pid, group, delegated, adj, False)
                if value is None:
                    continue
                if value == adj:
                    verified += 1
                else:
                    bad.append(f'PID {pid}: {value}' + (f' ({errors[pid]})' if pid in errors else ''))
            except (OSError, ValueError) as exc:
                bad.append(f'PID {pid}: {exc}')
        # Не объявляем успех при смене cgroup или появлении новых непроверенных процессов.
        now = props(unit, 'ControlGroup', 'ActiveState', 'MainPID')
        if now.get('ControlGroup') != group or now.get('ActiveState') != 'active' or process_snapshot(group, delegated) - final:
            bad.append('состав процессов изменился во время проверки; повторите запуск')
        if bad:
            emit('fail', f'{unit}: подтверждено {verified}; не подтверждено: ' + '; '.join(bad))
        elif verified:
            emit('ok', f'{unit}: OOMScoreAdjust={adj} подтверждён для {verified} процессов')
        elif now.get('MainPID') not in ('0', '', None):
            emit('fail', f'{unit}: активный MainPID, но процессы не подтверждены')
        else:
            emit('skip', f'{unit}: нет работающих процессов в управляемой cgroup')
    except (OSError, RuntimeError) as exc:
        emit('fail', f'{unit}: {exc}')


def main():
    ui_color = sys.stdout.isatty() and os.environ.get('TERM', 'dumb') != 'dumb' and 'NO_COLOR' not in os.environ
    ui_cyan = '\033[1;36m' if ui_color else ''
    ui_reset = '\033[0m' if ui_color else ''
    print(f'{ui_cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\nOOMProtector{ui_reset}\nУправление OOM-приоритетом служб\n{ui_cyan}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{ui_reset}\n', flush=True)
    print('  1. Установить / обновить\n  2. Удалить\n  0. Выход')
    choice = '2' if sys.argv[1:] == ['--uninstall'] else ask('Выберите действие [0–2]: ')
    if choice == '0': return 0
    if choice not in ('1', '2'):
        raise RuntimeError('Неверный выбор')
    old = discover()
    if choice == '2':
        if ask('Удалить собственные drop-in, восстановить ручные настройки и удалить резервные копии [y/N]: ').lower() != 'y':
            emit('info', 'Удаление отменено')
            return 0
        results = config_uninstall(old) if old else {}
        for d in BASE.glob('*.service.d'):
            if d.is_symlink() or not valid_name(d.name[:-2]) or not safe_dir(d): continue
            for name in (NAME,LATE,LEGACY):
                for p in d.glob(name+'.bak.*'):
                    if owned_legacy(p): PENDING_BACKUPS.add(p)
            p=d/(LEGACY+'.bak')
            if owned_legacy(p): PENDING_BACKUPS.add(p)
        for u, (adj, pref) in results.items():
            emit('info', f'{u}: восстановленная конфигурация OOMScoreAdjust={adj}, ManagedOOMPreference={pref or "недоступно"}')
            try:
                live(u, adj)
            except (OSError, RuntimeError) as exc:
                emit('fail', f'{u}: {exc}')
        result = summary('OOMProtector удалён')
        if result == 0:
            for name in old:
                d = BASE / (name + '.d')
                if safe_dir(d):
                    try: d.rmdir()
                    except OSError: pass
        return result
    units = []
    for name in [*DEFAULT_UNITS, *old]:
        u = canonical(name)
        if not u:
            emit('skip', f'{name}: служба не найдена'); continue
        if u not in units:
            units.append(u)
            emit('info', f'{u}: найдена')
    for name in ask('Дополнительные службы через пробел (Enter — пропустить): ').split():
        u = canonical(name)
        if not u:
            emit('skip', f'{name}: служба не найдена'); continue
        if u not in units:
            units.append(u)
    if not units:
        raise RuntimeError('Не найдено ни одной службы для защиты')
    existing = set()
    existing_pref = set()
    for name, paths in old.items():
        if not canonical(name):
            continue
        for path in paths:
            for line in path.read_text().splitlines():
                m = re.fullmatch(r'\s*OOMScoreAdjust\s*=\s*(-?\d+)\s*', line)
                if m and -1000 <= int(m[1]) <= 1000:
                    existing.add(int(m[1]))
                m = re.fullmatch(r'\s*ManagedOOMPreference\s*=\s*(none|avoid|omit)\s*', line)
                if m:
                    existing_pref.add(m[1])
    default = next(iter(existing)) if len(existing) == 1 else DEFAULT_ADJ
    if len(existing) > 1:
        emit('info', 'У ранее защищённых служб разные значения; укажите новое общее значение явно')
    raw = ask(f'OOMScoreAdjust от -1000 до 1000 [по умолчанию {default}]: ')
    if not raw and len(existing) > 1:
        raise RuntimeError('Не указано общее значение для служб с разными настройками')
    raw = raw or str(default)
    if not ADJ_RE.fullmatch(raw) or not -1000 <= int(raw) <= 1000:
        raise RuntimeError('OOMScoreAdjust должен быть целым числом от -1000 до 1000')
    adj = int(raw)
    if adj == -1000:
        emit('info', '-1000 исключает процесс из обычного выбора OOM-киллером ядра; возможна потеря других важных служб')
        if ask('Подтвердить -1000? [y/N]: ').lower() != 'y':
            raise RuntimeError('Установка отменена')
    pref = None
    # systemd-oomd требует unified cgroup v2. Сохраняем выбор для будущего запуска oomd.
    if Path('/sys/fs/cgroup/cgroup.controllers').is_file() and all(effective(u)[1] is not None for u in units):
        dp = next(iter(existing_pref)) if len(existing_pref) == 1 else 'avoid'
        if len(existing_pref) > 1:
            emit('info', 'У служб разные прежние ManagedOOMPreference; выберите общий режим явно')
        if dp not in ('none', 'avoid', 'omit'):
            dp = 'avoid'
        print('ManagedOOMPreference: none — без приоритета, avoid — пониженный приоритет выбора, omit — исключение кандидата при поддержке oomd.')
        pref = ask(f'Режим [none/avoid/omit, по умолчанию {dp}]: ')
        if not pref and len(existing_pref) > 1:
            raise RuntimeError('Не указан общий режим ManagedOOMPreference')
        pref = pref or dp
        if pref not in ('none', 'avoid', 'omit'):
            raise RuntimeError('Некорректный режим ManagedOOMPreference')
        if pref == 'omit':
            emit('info', 'omit не заменяет OOMScoreAdjust; учитывается oomd только при выполнении условий поддержки cgroup')
    else:
        emit('skip', 'ManagedOOMPreference недоступен для текущей системы; не изменяю')
    print('1) На лету, без перезапуска (рекомендуется)\n2) Перезапустить службы')
    apply = ask('Ваш выбор [1-2]: ')
    if apply not in ('1', '2'):
        raise RuntimeError('Неверный выбор')
    if apply == '2' and ask('Перезапуск Docker/SSH/x-ui может прервать соединения. Продолжить? [y/N]: ').lower() != 'y':
        raise RuntimeError('Установка отменена')
    config_install(units, old, adj, pref)
    for u in units:
        try:
            if apply == '2' and props(u, 'ActiveState').get('ActiveState') == 'active':
                ctl('restart', '--', u)
                emit('info', f'{u}: перезапущена')
            live(u, adj, write=(apply == '1'))
        except (OSError, RuntimeError) as exc:
            emit('fail', f'{u}: {exc}')
    print('Проверка: systemctl show -p OOMScoreAdjust -p ManagedOOMPreference x-ui.service')
    emit('info', 'Защита не устраняет нехватку RAM; при исчерпании памяти могут пострадать другие процессы.')
    return summary('OOMProtector настроен')


def summary(title):
    print(f'Подтверждено: {COUNTS["ok"]}; пропущено: {COUNTS["skip"]}; ошибок: {COUNTS["fail"]}')
    if COUNTS['fail']:
        emit('info', f'{title} с ошибками; проверьте сообщения выше. Успешные изменения не скрываются.')
        return 1
    for p in sorted(PENDING_BACKUPS):
        if safe_file(p): p.unlink()
    if title == 'OOMProtector удалён':
        for d in {p.parent for p in PENDING_BACKUPS}:
            try: d.rmdir()
            except OSError: pass
    journal_finish(title == 'OOMProtector удалён')
    print(f'[OK] {title}.')
    return 0


if __name__ == '__main__':
    lockfd = None
    try:
        if sys.argv[1:] not in ([], ['--uninstall']):
            raise RuntimeError('Использование: OOMProtector.sh [--uninstall]')
        os.umask(0o077)
        lockfd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        lockstat = os.fstat(lockfd)
        if not stat.S_ISREG(lockstat.st_mode) or lockstat.st_nlink != 1 or lockstat.st_uid != 0:
            raise RuntimeError('Небезопасный файл блокировки')
        try:
            fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('OOMProtector уже запущен')
        INPUT = os.fdopen(3, 'r')
        sys.exit(main())
    except KeyboardInterrupt:
        emit('fail', 'Выполнение прервано')
        sys.exit(130)
    except (RuntimeError, ValueError, OSError) as exc:
        emit('fail', str(exc))
        sys.exit(1)
    finally:
        if lockfd is not None:
            os.close(lockfd)
PY
