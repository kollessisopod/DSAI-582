"""Restricted, read-only Kolla service-log sampler. Works locally or via SSH python3 -c.

No user-constructed paths, commands, regular expressions, or shell execution.
All returned log lines are untrusted and may need operator redaction.
"""
import datetime as dt
import gzip
import json
import itertools
import os
import re
import sys

LOG_ROOT = '/var/log/kolla'
SERVICES = frozenset(('nova', 'neutron', 'cinder', 'keystone', 'glance', 'rabbitmq', 'placement', 'heat', 'octavia'))
STAMP = re.compile(r'(20\d\d-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)')
LOG_FILE = re.compile(r'^[A-Za-z0-9_.@-]+\.log(?:\.\d+)?(?:\.gz)?$')
SENSITIVE = re.compile(r'(?i)\b(password|passwd|secret|token|authorization|api[_-]?key)\b\s*[:=]\s*[^\s,;]+')
ERROR = re.compile(r'(?i)\b(ERROR|CRITICAL|WARNING|TRACEBACK|EXCEPTION|FAILED|TIMEOUT)\b|MessagingTimeout|AMQP')

def parse_date(s):
    if not s:
        return None
    v = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
    if v.tzinfo is None:
        v = v.replace(tzinfo=dt.timezone.utc)
    return v.astimezone(dt.timezone.utc)

def safe_line(line):
    # Context window is strictly limited; may still contain organization-specific data.
    return SENSITIVE.sub(lambda m: m.group(1)+'=[REDACTED]', line.rstrip('\r\n')[:450])

def probe(service, since, until, terms, max_lines=8, max_bytes=32*1024*1024):
    if service not in SERVICES:
        raise ValueError('Unknown log service')
    if len(terms) > 8 or any(not re.fullmatch(r'[A-Za-z0-9_.:-]{4,100}', t) for t in terms):
        raise ValueError('Invalid correlation term')
    start, end = parse_date(since), parse_date(until)
    base = os.path.join(LOG_ROOT, service)
    # glob.glob silently returns [] for non-searchable directories, so treating
    # its result as "not_present" misdiagnoses Kolla's root-protected log tree.
    # scandir explicitly distinguishes missing directories from access denial.
    out = {'service': service, 'directory': base, 'directory_access': 'ok',
           'files_found': 0, 'files_read': 0, 'bytes_scanned': 0,
           'limit_reached': False, 'permission_denied': False,
           'matched': [], 'generic': [], 'oldest_sampled_timestamp': None,
           'newest_sampled_timestamp': None}
    paths = []
    try:
        with os.scandir(base) as entries:
            for entry in entries:
                if not LOG_FILE.fullmatch(entry.name):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    paths.append((entry.path, entry.stat(follow_symlinks=False).st_mtime))
                except PermissionError:
                    out['permission_denied'] = True
                except OSError:
                    continue
    except PermissionError:
        out['directory_access'] = 'permission_denied'
        out['permission_denied'] = True
    except FileNotFoundError:
        out['directory_access'] = 'not_present'
    except NotADirectoryError:
        out['directory_access'] = 'not_present'
    except OSError:
        out['directory_access'] = 'read_error'
    paths = [path for path, _ in sorted(paths, key=lambda item: item[1], reverse=True)]
    out['files_found'] = len(paths)
    scanned = 0
    ts_first = None
    ts_last = None
    for p in paths[:50]:
        if scanned >= max_bytes:
            out['limit_reached'] = True
            break
        try:
            opener = gzip.open if p.endswith('.gz') else open
            with opener(p, 'rt', encoding='utf-8', errors='replace') as fh:
                out['files_read'] += 1
                first_line = next(fh, '')
                first_stamp = STAMP.search(first_line[:100])
                earliest = parse_date(first_stamp.group(1)+'T'+first_stamp.group(2)+'Z') if first_stamp else None
                # Files are written in chronological order by Kolla services. Skip files
                # that begin after the requested historical window.
                if end and earliest and earliest > end:
                    ts_first = min(ts_first, earliest) if ts_first else earliest
                    ts_last = max(ts_last, earliest) if ts_last else earliest
                    continue
                for line in itertools.chain([first_line], fh):
                    scanned += len(line.encode('utf-8', errors='replace'))
                    if scanned > max_bytes:
                        out['limit_reached'] = True
                        break
                    m = STAMP.search(line[:100])
                    instant = parse_date(m.group(1)+'T'+m.group(2)+'Z') if m else None
                    if instant:
                        ts_first = min(ts_first, instant) if ts_first else instant
                        ts_last = max(ts_last, instant) if ts_last else instant
                    if start and (instant is None or instant < start):
                        continue
                    if end and (instant is None or instant > end):
                        continue
                    if terms and any(t.lower() in line.lower() for t in terms):
                        if len(out['matched']) < max_lines:
                            out['matched'].append({'file': os.path.basename(p), 'timestamp': instant.isoformat() if instant else None,
                                                   'match_kind': 'correlated_or_signature', 'line': safe_line(line)})
                    elif ERROR.search(line) and len(out['generic']) < min(3, max_lines):
                        out['generic'].append({'file': os.path.basename(p), 'timestamp': instant.isoformat() if instant else None,
                                               'match_kind': 'unattributed', 'line': safe_line(line)})
                if out['limit_reached']:
                    break
        except PermissionError:
            out['permission_denied'] = True
        except (OSError, EOFError, UnicodeError):
            # Rotated files can be replaced or corrupted while being read.
            continue
    out['bytes_scanned'] = scanned
    out['oldest_sampled_timestamp'] = ts_first.isoformat() if ts_first else None
    out['newest_sampled_timestamp'] = ts_last.isoformat() if ts_last else None
    out['requested_window_predates_sampled_logs'] = bool(end and ts_first and ts_first > end and not out['matched'])
    return out

if __name__ == '__main__':
    # Inputs from CLI controller are validated again on the remote host.
    try:
        service, since, until, terms_json, max_lines, max_bytes = sys.argv[1:]
        result = probe(service, since, until, json.loads(terms_json), int(max_lines), int(max_bytes))
        print(json.dumps(result, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({'error': type(exc).__name__}))
        sys.exit(2)
