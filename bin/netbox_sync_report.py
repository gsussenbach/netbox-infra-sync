#!/usr/bin/env python3
"""Summarise one netbox-sync run and mail it. Run from ExecStopPost=.

ExecStopPost runs whether the unit succeeded or failed, which is why the
summary comes from here rather than from OnFailure= - a success summary is
the half that proves the job still runs at all. Silence then means "the timer
did not fire", which is a far easier thing to notice than a missing failure.

systemd provides INVOCATION_ID, SERVICE_RESULT, EXIT_CODE and EXIT_STATUS to
ExecStopPost. INVOCATION_ID is what makes this report on the run that just
happened rather than on whatever is newest in the journal.

Config, /etc/netbox-sync/report.env (mode 0640, root:netbox-sync):

    MAIL_TO=netops@example.com
    MAIL_FROM=netbox-sync@example.com
    SMTP_URL=smtp://smtp.example.com:25
    # SMTP_USER= / SMTP_PASS=   only if the relay needs authentication
    # ATTACH_LOG=1              attach this run's log, zipped and redacted
    # ATTACH_MAX_KB=5000        skip the attachment above this size

With SMTP_URL unset the message is written to OUTBOX and nothing is sent, so
the content and subject lines can be reviewed before any mail path exists.

    netbox_sync_report.py                 # from ExecStopPost
    netbox_sync_report.py --log FILE      # render from a log file, for testing
    netbox_sync_report.py --dry-run       # never send, print to stdout
"""
import argparse
import ast
import datetime
import email.utils
import html as html_mod
import os
import re
import socket
import subprocess
import sys
import textwrap
import zipfile
from io import BytesIO
from email import policy
from email.message import EmailMessage
from collections import Counter

OUTBOX = '/var/log/netbox-sync/last-report.eml'
MAX_ERROR_LINES = 15

# netbox-sync logs 'LEVEL: message' behind a ' - ' separator, but the guard and
# the wrapper print bare 'ERROR:' lines. Matching only the first form missed
# the fatal line in a failed run - the one line most worth reading.
ERROR_RE = re.compile(r'(?: - (?:ERROR|CRITICAL)|(?:^|: )(?:ERROR|CRITICAL)):')

# One known-benign failure signature, reported but not counted as a failure.
#
# netbox-sync 1.8.1 creates a fresh MAC address object for an address it has
# already seen rather than reusing the existing one, then orphans the previous
# generation by detaching it. NetBox refuses to detach a MAC that its interface
# designates as the primary, so the PATCH is rejected. The rejection leaves the
# correct state in place - the live MAC stays assigned and primary - so this is
# noise, not damage.
#
# Only the three consecutive lines netbox-sync emits for one rejected detach
# are excused. A different 400 on the same endpoint keeps its PATCH line,
# because that line is forgiven only when the primary-MAC message sits beside
# it. Set SUPPRESS_KNOWN=0 in report.env to treat these as ordinary errors.
BENIGN_CORE_RE = re.compile(
    r'Cannot unassign MAC Address while it is designated as the primary MAC')
BENIGN_BEFORE_RE = re.compile(
    r'PATCH /api/dcim/mac-addresses/\d+/ Bad Request')
BENIGN_AFTER_RE = re.compile(
    r"Request Failed for MAC address\. Used data: "
    r"\{'assigned_object_id': None")
BENIGN_NOTE = (
    'netbox-sync recreates MAC address objects each run and cannot detach one '
    'designated as an interface primary MAC. The live assignment is left '
    'intact, so no data is lost.')


def split_known(errors):
    """Partition error lines into (real, benign)."""
    benign = set()
    for i, line in enumerate(errors):
        if not BENIGN_CORE_RE.search(line):
            continue
        benign.add(i)
        if i and BENIGN_BEFORE_RE.search(errors[i - 1]):
            benign.add(i - 1)
        if i + 1 < len(errors) and BENIGN_AFTER_RE.search(errors[i + 1]):
            benign.add(i + 1)
    return ([l for i, l in enumerate(errors) if i not in benign],
            [l for i, l in enumerate(errors) if i in benign])


def plural(word, n):
    if n == 1:
        return word
    return word + ('es' if word.endswith(('s', 'x', 'z', 'ch', 'sh')) else 's')


def read_env(path='/etc/netbox-sync/report.env'):
    cfg = {}
    try:
        with open(path, encoding='utf-8') as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, _, v = line.partition('=')
                    cfg[k.strip()] = v.strip()
    except OSError:
        pass
    # the environment wins, so a unit can override without editing the file
    for k in ('MAIL_TO', 'MAIL_FROM', 'SMTP_URL', 'SMTP_USER', 'SMTP_PASS',
              'SUPPRESS_KNOWN', 'ATTACH_LOG', 'ATTACH_MAX_KB'):
        if os.environ.get(k):
            cfg[k] = os.environ[k]
    return cfg


def journal_for_this_run():
    inv = os.environ.get('INVOCATION_ID')
    cmd = ['journalctl', '--no-pager', '-o', 'short-iso']
    cmd += [f'_SYSTEMD_INVOCATION_ID={inv}'] if inv else \
           ['-u', 'netbox-sync.service', '-n', '5000']
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as e:
        return f'(could not read the journal: {e})'


UPDATE_RE = re.compile(
    r"Updating NetBox '([^']+)' object '([^']*)' with data: (\{.*\})\s*$")
STATUS_RE = re.compile(r'Received HTTP Status (\d{3})')
FAILED_RE = re.compile(r'Request Failed for ')
TAGS_RE = re.compile(
    r"(\w[\w ]*?) '([^']*)' attribute 'tags' changed from '(\[.*?\])' "
    r"to '(\[.*?\])'")
ORPHAN_RE = re.compile(
    r"Object '([^']+)' '([^']*)' is Orphaned\. Last time changed: "
    r"(\d{4}-\d{2}-\d{2})")
# "Current interface 'vNIC 1 (net-a) (sql02)' for IP '192.0.2.32/24'
#  and this one 'vNIC 1 (net-a) (sql01)' are both enabled"
DUP_RE = re.compile(r"Current interface '[^']*\(([^()]*)\)' for IP '([^']+)' "
                    r"and this one '[^']*\(([^()]*)\)' are both enabled")
DELETE_RE = re.compile(r"Sending DELETE to '[^']*/api/([a-z-]+/[a-z-]+)/")
ORPHAN_TAG = 'Orphaned'


def _data(text):
    """The dict netbox-sync logs with an update. Python repr, so literal_eval."""
    try:
        d = ast.literal_eval(text)
        return d if isinstance(d, dict) else {}
    except (ValueError, SyntaxError):
        return {k: True for k in re.findall(r"'(\w+)':", text)}


def prune_delay(path='/etc/netbox-sync/settings.ini'):
    try:
        with open(path, encoding='utf-8') as fh:
            m = re.search(r'^\s*prune_delay_in_days\s*=\s*(\d+)', fh.read(), re.M)
            return int(m.group(1)) if m else 30
    except OSError:
        return 30


def summarise(log, delay=30):
    s = {}
    s['created'] = Counter(
        re.findall(r'Created new ([A-Za-z_ ]+?) object', log))
    s['errors'], s['benign'] = split_known(
        [l for l in log.splitlines() if ERROR_RE.search(l)])
    m = re.search(r'Completed NetBox Sync in ([^\n]+)', log)
    s['duration'] = m.group(1).strip() if m else None
    s['held'] = 'all invariants held' in log
    s['fails'] = re.findall(r'FAIL: ([^\n]+)', log)
    m = re.search(r'the sync command exited (\d+)', log)
    s['sync_exit'] = m.group(1) if m else None

    # --- updates, and what they did to each object ---
    # Each "Updating" line is followed by the PATCH's status. A rejected PATCH
    # changed nothing, so it must not count - the known MAC issue is exactly
    # that. Objects can be updated twice in one run (a MAC detached, then
    # re-attached), so assignment is judged on the LAST successful update.
    updates = []                      # [type, name, data, ok]
    pending = None
    tags = {}                         # (type, name) -> [first_from, last_to]
    for line in log.splitlines():
        m = UPDATE_RE.search(line)
        if m:
            pending = [m.group(1), m.group(2), _data(m.group(3)), None]
            updates.append(pending)
            continue
        if pending and pending[3] is None:
            m = STATUS_RE.search(line)
            if m:
                pending[3] = m.group(1).startswith('2')
                continue
            if FAILED_RE.search(line):
                pending[3] = False
                continue
        m = TAGS_RE.search(line)
        if m:
            kind = {'ip address': 'IP address', 'mac address': 'MAC address'
                    }.get(m.group(1).lower(), m.group(1))
            key = (kind, m.group(2))
            t = tags.setdefault(key, [m.group(3), None])
            t[1] = m.group(4)
    # no status line seen (a lower log level): trust the update
    done = [u for u in updates if u[3] is not False]
    s['update_failed'] = len(updates) - len(done)

    s['updated'] = Counter(t for t, _ in {(u[0], u[1]) for u in done})
    s['updated_objects'] = len({(u[0], u[1]) for u in done})
    fields = Counter()
    for u in done:
        fields.update(k for k in u[2] if k != 'tags')
    s['updated_fields'] = fields

    final = {}
    for u in done:
        if 'assigned_object_id' in u[2]:
            final[(u[0], u[1])] = u[2]['assigned_object_id']
    # Why each one came off. Two VMs claiming one address is the fault the
    # guard fails on; anything else is the source no longer reporting it (a
    # re-IP or a removed VM/NIC), which is normal.
    dup = {}
    for a, ip, b in DUP_RE.findall(log):
        dup.setdefault(ip, set()).update((a, b))
    s['unassigned'] = []
    for (t, n), v in sorted(final.items()):
        if v is not None:
            continue
        why = (f'claimed by {" and ".join(sorted(dup[n]))}' if n in dup
               else 'no longer reported by the source')
        s['unassigned'].append(f'{t} {n}  - {why}')
    s['unassigned_dup'] = sum(1 for u in s['unassigned'] if 'claimed by' in u)

    # --- orphans: new this run vs. everything waiting to be pruned ---
    # "is Orphaned" is printed by the prune pass for EVERY object carrying the
    # tag, not just the ones tagged tonight, so it is the backlog. What this run
    # added is read from the tag changes, start state vs. end state.
    s['newly_orphaned'] = sorted(
        f'{t} {n}' for (t, n), (a, b) in tags.items()
        if b and ORPHAN_TAG in b and ORPHAN_TAG not in a)
    s['recovered'] = sorted(
        f'{t} {n}' for (t, n), (a, b) in tags.items()
        if b and ORPHAN_TAG in a and ORPHAN_TAG not in b)
    backlog = ORPHAN_RE.findall(log)
    s['pruned'] = len(backlog)
    s['backlog'] = Counter(t for t, _, _ in backlog)
    s['delay'] = delay
    if backlog:
        first = min(d for _, _, d in backlog)
        s['first_delete'] = (datetime.date.fromisoformat(first)
                             + datetime.timedelta(days=delay)).isoformat()
    else:
        s['first_delete'] = None
    s['deleted'] = Counter(DELETE_RE.findall(log))
    return s


def change_bits(s):
    """Short phrases for the subject line, most important first."""
    bits = []
    if s['unassigned_dup']:
        bits.append(f'{s["unassigned_dup"]} IP claimed by two VMs')
    if len(s['unassigned']) > s['unassigned_dup']:
        bits.append(f'{len(s["unassigned"]) - s["unassigned_dup"]} detached')
    for key in ('virtual machine', 'device', 'IP address',
                'virtual machine interface', 'interface'):
        n = s['created'].get(key)
        if n:
            bits.append(f'{n} {plural(key, n)} created')
    if s['created'] and not any('created' in b for b in bits):
        bits += [f'{n} {plural(k, n)} created'
                 for k, n in s['created'].most_common(1)]
    if s['updated_objects']:
        bits.append(f'{s["updated_objects"]} updated')
    if s['newly_orphaned']:
        bits.append(f'{len(s["newly_orphaned"])} orphaned')
    if s['deleted']:
        bits.append(f'{sum(s["deleted"].values())} deleted')
    return bits


PREFIX = '[vCenter sync]'      # mail subject prefix (was [NetBox sync] until 2026-10-22)


def subject(result, exit_status, s):
    completed = result == 'success' or (result == 'unknown' and s['duration'])
    ok = completed and s['held'] and not s['fails'] and not s['errors']
    if ok:
        # 'no changes' only when nothing was created, updated, orphaned or
        # deleted. It used to look at creations alone, and on 2026-10-15
        # said 'no changes' over 39 updates and four detached addresses.
        bits = change_bits(s)
        made = ', '.join(bits[:4]) if bits else 'no changes'
        dur = f' in {s["duration"]}' if s['duration'] else ''
        return f'{PREFIX} OK - {made}{dur}'
    if s['fails']:
        return (f'{PREFIX} FAILED - {len(s["fails"])} invariant'
                f'{"s" if len(s["fails"]) != 1 else ""} moved')
    if s['sync_exit']:
        return (f'{PREFIX} FAILED - sync exited {s["sync_exit"]}, '
                f'invariants not checked')
    if s['errors']:
        n = len(s['errors'])
        return f'{PREFIX} FAILED - {n} {plural("error", n)}'
    return f'{PREFIX} FAILED - {result} (exit {exit_status})'


def body(result, exit_status, s, host, log_tail=()):
    out = [f'host            {host}',
           f'systemd result  {result} (exit {exit_status})',
           f'duration        {s["duration"] or "did not complete"}']
    if s['fails']:
        out.append(f'guard           {len(s["fails"])} invariant(s) MOVED')
    elif s['held']:
        out.append('guard           all invariants held')
    else:
        out.append('guard           did not reach the invariant check')
    out.append('')

    if s['fails']:
        out.append('Invariants that moved')
        out += [f'  - {f}' for f in s['fails']]
        out.append('')

    if s['created']:
        out.append('Objects created')
        for k, n in s['created'].most_common():
            out.append(f'  {n:>6}  {k}')
        out.append(f'  {sum(s["created"].values()):>6}  total')
    else:
        out.append('Objects created: none')
    out.append('')

    if s['unassigned']:
        out.append(f'Detached from their interface ({len(s["unassigned"])})')
        out += [f'  {u}' for u in s['unassigned'][:MAX_ERROR_LINES]]
        if s['unassigned_dup']:
            out.append('  "Claimed by" means two VMs report the same address')
            out.append('  (often a cluster IP). Exclude it in permitted_subnets')
            out.append('  and assign it by hand, or pruning deletes it.')
        else:
            out.append('  No longer reported (a re-IP or a removed VM/NIC);')
            out.append('  pruning removes them after the delay. Expected.')
        out.append('')

    if s['updated']:
        out.append(f'Objects updated: {s["updated_objects"]}')
        for k, n in s['updated'].most_common():
            out.append(f'  {n:>6}  {k}')
        if s['updated_fields']:
            out.append('  fields: ' + ', '.join(
                f'{k} ({n})' for k, n in s['updated_fields'].most_common()))
        if s['update_failed']:
            out.append(f'  {s["update_failed"]} update(s) rejected by NetBox')
    else:
        out.append('Objects updated: none')
    out.append('')

    out += orphan_lines(s)

    if s['errors']:
        out.append(f'Errors ({len(s["errors"])})')
        out += [f'  {tidy(l)}' for l in s['errors'][:MAX_ERROR_LINES]]
        if len(s['errors']) > MAX_ERROR_LINES:
            out.append(f'  ... and {len(s["errors"]) - MAX_ERROR_LINES} more')
        out.append('')

    if s['benign']:
        n = len(s['benign'])
        out.append(f'Known issues, not counted as failures ({n})')
        out += [f'  {tidy(l)}' for l in s['benign'][:MAX_ERROR_LINES]]
        if n > MAX_ERROR_LINES:
            out.append(f'  ... and {n - MAX_ERROR_LINES} more')
        for line in textwrap.wrap(BENIGN_NOTE, 68):
            out.append(f'  {line}')
        out.append('')

    if not s['duration'] and not s['held'] and not s['fails']:
        tail = [l for l in log_tail if l.strip()][-8:]
        if tail:
            out.append('Last lines of the run')
            out += [f'  {l}' for l in tail]
            out.append('')

    out += ['Full log']
    if s.get('attach_note'):
        out.append(f'  {s["attach_note"]}')
    out += ['  journalctl -u netbox-sync.service --no-pager',
            '  /var/log/netbox-sync/netbox_sync.log']
    return '\n'.join(out) + '\n'


SANS = ("-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,"
        "Helvetica,Arial,sans-serif")
MONO = "Consolas,'SF Mono',Menlo,'DejaVu Sans Mono',monospace"
WIDTH = 680

# Outlook's desktop renderer is Word, which ignores max-width, word-break and
# overflow-wrap, and adds its own paragraph spacing inside table cells. So the
# layout is a fixed-width table, the resets below are mandatory rather than
# tidiness, and anything that could be a long unbroken string goes in a
# table-layout:fixed cell - the one construct Word will not let expand.
RESET = (
    "<style>"
    "body,table,td,div,p,span{margin:0;padding:0;"
    "mso-line-height-rule:exactly}"
    "table{border-collapse:collapse;mso-table-lspace:0;mso-table-rspace:0}"
    "@media only screen and (max-width:700px){"
    ".wrap{width:100%!important}}"
    "</style>")

INK, MUTE, FAINT = '#1f2328', '#656f7a', '#98a2ac'
RULE, CARD, CANVAS = '#e3e8ed', '#ffffff', '#f4f6f8'
TONES = {                       # text, fill, border
    'ok':   ('#0f6b3f', '#eaf5ef', '#c5dfd1'),
    'bad':  ('#9c2027', '#fcecee', '#f0c8cc'),
    'warn': ('#7a5410', '#fdf4e6', '#ebdcc0'),
    'code': (INK, '#f7f9fa', RULE),
}

JOURNAL_RE = re.compile(r'^\S+T\S+ \S+ \S+?\[\d+\]: ')
STAMP_RE = re.compile(r'^\d{4}-\d{2}-\d{2} (\d{2}:\d{2}:\d{2})(?:,\d+)? - ')


def tidy(line):
    """Strip the journal prefix and the redundant date from a log line.

    '2026-10-14T11:37:38-07:00 host python[230552]: 2026-10-14 11:37:38,820 -
    ERROR: ...' becomes '11:37:38  ERROR: ...'. Host is in the summary, pid and
    full timestamps are in the log the footer points at, and the date is the
    message's own Date header, so none of it earns the width it costs.
    """
    line = JOURNAL_RE.sub('', line.rstrip())
    return STAMP_RE.sub(lambda m: f'{m.group(1)}  ', line)


def _esc(t):
    return html_mod.escape(str(t))


def _block(lines, tone='code'):
    """A fixed-layout cell, the only thing Word will not let a long line widen."""
    fg, bg, br = TONES[tone]
    # Word collapses runs of spaces; keep column alignment with &nbsp;
    rows = '<br>'.join(_esc(l).replace('  ', '&nbsp; ') for l in lines)
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" '
            f'border="0" width="100%" style="table-layout:fixed;width:100%">'
            f'<tr><td style="background:{bg};border:1px solid {br};'
            f'padding:9px 11px;font-family:{MONO};font-size:11px;'
            f'line-height:17px;color:{fg};word-wrap:break-word;'
            f'overflow-wrap:break-word">{rows}</td></tr></table>')


def _section(title):
    return (f'<tr><td style="padding:20px 0 7px"><div style="font-family:{SANS};'
            f'font-size:12px;font-weight:700;color:{INK};'
            f'border-bottom:1px solid {RULE};padding-bottom:5px">'
            f'{_esc(title)}</div></td></tr>')


def _row(cells):
    return f'<tr><td style="padding:0">{cells}</td></tr>'


def _note(text, size=12, raw=False):
    t = text if raw else _esc(text)
    return (f'<div style="font-family:{SANS};font-size:{size}px;color:{MUTE};'
            f'line-height:17px;padding-top:4px">{t}</div>')


def _counts(counter, total, label='total'):
    body = ''
    for k, n in counter.most_common():
        body += (f'<tr><td width="56" align="right" '
                 f'style="padding:4px 14px 4px 0;font-family:{MONO};'
                 f'font-size:13px;color:{INK};line-height:18px">{n}</td>'
                 f'<td style="padding:4px 0;font-family:{SANS};'
                 f'font-size:13px;color:{INK};line-height:18px">'
                 f'{_esc(k)}</td></tr>')
    body += (f'<tr><td align="right" style="border-top:1px solid {RULE};'
             f'padding:5px 14px 0 0;font-family:{MONO};font-size:13px;'
             f'font-weight:700;color:{INK};line-height:18px">{total}</td>'
             f'<td style="border-top:1px solid {RULE};padding:5px 0 0;'
             f'font-family:{SANS};font-size:13px;font-weight:700;'
             f'color:{INK};line-height:18px">{_esc(label)}</td></tr>')
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" '
            f'border="0">{body}</table>')


def orphan_lines(s, html=False):
    """New this run, recovered, deleted, and the backlog with its first date."""
    out = [] if html else ['Orphans']
    ind = '' if html else '  '
    out.append(f'{ind}newly orphaned this run  {len(s["newly_orphaned"])}')
    out += [f'{ind}  {o}' for o in s['newly_orphaned'][:MAX_ERROR_LINES]]
    if s['recovered']:
        out.append(f'{ind}seen again, tag removed  {len(s["recovered"])}')
    if s['deleted']:
        out.append(f'{ind}deleted by pruning       '
                   f'{sum(s["deleted"].values())}  ('
                   + ', '.join(f'{n} {k}' for k, n in s['deleted'].most_common())
                   + ')')
    out.append(f'{ind}waiting to be pruned     {s["pruned"]}'
               + (f'  (' + ', '.join(f'{n} {k}' for k, n in
                                     s['backlog'].most_common()) + ')'
                  if s['backlog'] else ''))
    if s['first_delete']:
        out.append(f'{ind}first deletion due       {s["first_delete"]}'
                   f'  ({s["delay"]} days after last change)')
    if not html:
        out.append('')
    return out


def body_html(result, exit_status, s, host, subj):
    ok = subj.startswith(f'{PREFIX} OK')
    head = subj.split('] ', 1)[-1]
    word, _, rest = head.partition(' - ')
    fg, bg, br = TONES['ok' if ok else 'bad']
    out = []

    # status band
    out.append(_row(
        f'<table role="presentation" cellpadding="0" cellspacing="0" '
        f'border="0" width="100%"><tr>'
        f'<td style="background:{bg};border-left:3px solid {fg};'
        f'padding:11px 14px;font-family:{SANS}">'
        f'<span style="font-size:15px;font-weight:700;color:{fg};'
        f'letter-spacing:.02em">{_esc(word)}</span>'
        + (f'<span style="font-size:14px;color:{INK}">&nbsp; &nbsp;'
           f'{_esc(rest)}</span>' if rest else '')
        + '</td></tr></table>'))

    # facts
    facts = [('Host', host),
             ('Duration', s['duration'] or 'did not complete'),
             ('Systemd result', f'{result} (exit {exit_status})')]
    if s['fails']:
        n = len(s['fails'])
        facts.append(('Guard', f'{n} {plural("invariant", n)} MOVED'))
    elif s['held']:
        facts.append(('Guard', 'all invariants held'))
    else:
        facts.append(('Guard', 'did not reach the invariant check'))

    rows = ''
    for i, (k, v) in enumerate(facts):
        edge = '' if i == 0 else f'border-top:1px solid {RULE};'
        rows += (f'<tr>'
                 f'<td width="120" style="{edge}padding:6px 14px 6px 0;'
                 f'font-family:{SANS};font-size:13px;color:{MUTE};'
                 f'line-height:18px;vertical-align:top">{_esc(k)}</td>'
                 f'<td style="{edge}padding:6px 0;font-family:{MONO};'
                 f'font-size:12px;color:{INK};line-height:18px">'
                 f'{_esc(v)}</td></tr>')
    out.append(_row(f'<table role="presentation" cellpadding="0" '
                    f'cellspacing="0" border="0" width="100%" '
                    f'style="margin-top:16px">{rows}</table>'))

    if s['fails']:
        out.append(_section(f'{len(s["fails"])} '
                            f'{plural("invariant", len(s["fails"]))} moved'))
        out.append(_row(_block([tidy(f) for f in s['fails']], 'bad')))

    # objects created
    out.append(_section('Objects created'))
    if s['created']:
        out.append(_row(_counts(s['created'], sum(s['created'].values()))))
    else:
        out.append(_row(f'<div style="font-family:{SANS};font-size:13px;'
                        f'color:{MUTE};line-height:18px">Nothing created.</div>'))

    if s['unassigned']:
        n = len(s['unassigned'])
        out.append(_section(f'{n} detached from their interface'))
        out.append(_row(_block(s['unassigned'][:MAX_ERROR_LINES], 'warn' if s['unassigned_dup'] else 'code')))
        tone_note = ('&ldquo;Claimed by&rdquo; means two VMs report the same '
                     'address, often a cluster IP. Exclude it in '
                     'permitted_subnets and assign it by hand, or pruning '
                     'deletes it.' if s['unassigned_dup'] else
                     'No longer reported by the source &mdash; a re-IP or a '
                     'removed VM or NIC. Pruning removes them after the '
                     'delay; this is expected.')
        out.append(_row(_note(tone_note, raw=True)))

    out.append(_section('Objects updated'))
    if s['updated']:
        out.append(_row(_counts(s['updated'], s['updated_objects'],
                                'objects')))
        if s['updated_fields']:
            out.append(_row(_note('Fields changed: ' + ', '.join(
                f'{k} ({n})' for k, n in s['updated_fields'].most_common()))))
        if s['update_failed']:
            out.append(_row(_note(f'{s["update_failed"]} update(s) rejected '
                                  f'by NetBox.')))
    else:
        out.append(_row(_note('Nothing updated.', size=13)))

    if s['pruned'] or s['newly_orphaned'] or s['recovered'] or s['deleted']:
        out.append(_section('Orphans'))
        out.append(_row(_block(orphan_lines(s, html=True), 'code')))

    for key, tone, title, note in (
            ('errors', 'bad', None, None),
            ('benign', 'warn', None, BENIGN_NOTE)):
        lines = s[key]
        if not lines:
            continue
        n = len(lines)
        if key == 'errors':
            title = f'{n} {plural("error", n)}'
        else:
            title = f'{n} known {plural("issue", n)}, not counted as failures'
        shown = [tidy(l) for l in lines[:MAX_ERROR_LINES]]
        if n > MAX_ERROR_LINES:
            shown.append(f'... and {n - MAX_ERROR_LINES} more')
        out.append(_section(title))
        out.append(_row(_block(shown, tone)))
        if note:
            out.append(_row(f'<div style="font-family:{SANS};font-size:12px;'
                            f'color:{MUTE};line-height:17px;padding-top:6px">'
                            f'{_esc(note)}</div>'))

    out.append(_section('Full log'))
    if s.get('attach_note'):
        out.append(_row(_note(s['attach_note'])))
    out.append(_row(_block(['journalctl -u netbox-sync.service --no-pager',
                            '/var/log/netbox-sync/netbox_sync.log'])))
    out.append(_row(
        f'<div style="font-family:{SANS};font-size:11px;color:{FAINT};'
        f'line-height:16px;padding-top:18px">netbox_sync_report.py on '
        f'{_esc(host)}</div>'))

    inner = ''.join(out)
    return (
        f'<!doctype html><html><head><meta charset="utf-8">{RESET}</head>'
        f'<body style="background:{CANVAS}">'
        f'<table role="presentation" cellpadding="0" cellspacing="0" '
        f'border="0" width="100%" style="background:{CANVAS}">'
        f'<tr><td align="center" style="padding:20px 10px">'
        f'<table role="presentation" class="wrap" cellpadding="0" '
        f'cellspacing="0" border="0" width="{WIDTH}" '
        f'style="width:{WIDTH}px;background:{CARD};'
        f'border:1px solid {RULE}"><tr><td style="padding:18px 20px 22px">'
        f'<table role="presentation" cellpadding="0" cellspacing="0" '
        f'border="0" width="100%">{inner}</table>'
        f'</td></tr></table></td></tr></table></body></html>')


# --- the run log as an attachment ------------------------------------------
# The journal for this invocation is exactly what the summary was built from,
# guard output included, so that is what gets attached - not netbox_sync.log,
# which spans every run and lacks the guard's lines. Zipped because Windows
# opens .zip natively and a DEBUG2 run compresses from ~1 MB to ~100 KB.
#
# Secrets are removed first: the exact NetBox token and vCenter password, then
# anything shaped like a credential. The mail goes to a distribution list.
SECRET_RES = (
    re.compile(r'(?i)((?:api_)?token|password|passwd|secret)(["\']?\s*[:=]\s*["\']?)'
               r'[^\s"\',}]+'),
    re.compile(r'(?i)(Authorization["\']?\s*[:=]\s*["\']?(?:Token|Bearer|Basic)\s+)\S+?'
               r'(?=["\'\s,}]|$)'),
)


def secrets(settings='/etc/netbox-sync/settings.ini'):
    vals = {os.environ.get('NETBOX_TOKEN', '')}
    try:
        with open(settings, encoding='utf-8') as fh:
            vals |= set(re.findall(r'^\s*(?:api_token|password)\s*=\s*(\S+)',
                                   fh.read(), re.M))
    except OSError:
        pass
    return {v for v in vals if len(v) >= 6}


def redact(log, known=()):
    for v in sorted(known, key=len, reverse=True):
        log = log.replace(v, '***')
    log = SECRET_RES[0].sub(lambda m: m.group(1) + m.group(2) + '***', log)
    return SECRET_RES[1].sub(lambda m: m.group(1) + '***', log)


def log_attachment(log, host, max_kb=5000):
    """(filename, bytes) of the zipped, redacted log, or (None, reason)."""
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M')
    inner = f'netbox-sync-{host}-{stamp}.log'
    buf = BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr(inner, redact(log, secrets()))
    data = buf.getvalue()
    if len(data) > max_kb * 1024:
        return None, (f'log not attached: {len(data) // 1024} KB zipped, over the '
                      f'{max_kb} KB limit (ATTACH_MAX_KB)')
    return (inner[:-4] + '.zip', data), None


def compose(cfg, subj, text, html=None, attachment=None):
    m = EmailMessage(policy=policy.SMTP)
    m['From'] = cfg['MAIL_FROM']
    m['To'] = cfg['MAIL_TO']
    m['Subject'] = subj
    m['Date'] = email.utils.formatdate(localtime=True)
    m['Message-ID'] = email.utils.make_msgid()
    m['Auto-Submitted'] = 'auto-generated'
    m['X-Auto-Response-Suppress'] = 'All'
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype='html')
    if attachment:
        name, data = attachment
        m.add_attachment(data, maintype='application', subtype='zip',
                         filename=name)
    return m.as_string()


def send(cfg, msg):
    """Hand the message to curl on stdin. Credentials never reach argv."""
    cmd = ['curl', '--silent', '--show-error', '--fail', '--max-time', '60',
           '--url', cfg['SMTP_URL'],
           '--mail-from', cfg['MAIL_FROM'],
           '--mail-rcpt', cfg['MAIL_TO'],
           '--upload-file', '-',
           '--ssl-reqd']
    if cfg.get('SMTP_USER'):
        cmd += ['--user', f'{cfg["SMTP_USER"]}:{cfg.get("SMTP_PASS", "")}']
    r = subprocess.run(cmd, input=msg, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--log', help='read a log file instead of the journal')
    ap.add_argument('--dry-run', action='store_true', help='never send')
    ap.add_argument('--html', metavar='FILE',
                    help='write just the HTML part here, for previewing')
    a = ap.parse_args()

    cfg = read_env()
    cfg.setdefault('MAIL_TO', 'netops@example.com')
    cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')

    log = open(a.log, encoding='utf-8', errors='replace').read() if a.log \
        else journal_for_this_run()
    result = os.environ.get('SERVICE_RESULT', 'success' if a.log else 'unknown')
    exit_status = os.environ.get('EXIT_STATUS', os.environ.get('EXIT_CODE', '-'))

    s = summarise(log, prune_delay())
    if cfg.get('SUPPRESS_KNOWN', '1').lower() not in ('1', 'true', 'yes', 'on'):
        s['errors'] += s['benign']
        s['benign'] = []
    subj = subject(result, exit_status, s)
    host = socket.gethostname()

    att, s['attach_note'] = None, None
    if cfg.get('ATTACH_LOG', '1').lower() in ('1', 'true', 'yes', 'on'):
        try:
            att, s['attach_note'] = log_attachment(
                log, host, int(cfg.get('ATTACH_MAX_KB', '5000')))
        except Exception as e:          # never lose the report over the log
            s['attach_note'] = f'log not attached: {e}'
        if att:
            s['attach_note'] = f'attached: {att[0]} (secrets removed)'

    msg = compose(cfg, subj,
                  body(result, exit_status, s, host, log.splitlines()),
                  body_html(result, exit_status, s, host, subj), att)

    if a.html:
        with open(a.html, 'w', encoding='utf-8') as fh:
            fh.write(body_html(result, exit_status, s, host, subj))
        print(f'wrote {a.html}')

    if a.dry_run or not cfg.get('SMTP_URL'):
        try:
            with open(OUTBOX, 'w', encoding='utf-8') as fh:
                fh.write(msg)
        except OSError:
            pass
        if a.dry_run:
            print(msg)
        else:
            print(f'no SMTP_URL set; wrote {OUTBOX}', file=sys.stderr)
        return 0

    rc, out = send(cfg, msg)
    if rc:
        # never fail the unit because the report could not be sent
        print(f'could not send the run report (curl {rc}): {out}',
              file=sys.stderr)
    else:
        print(f'run report sent: {subj}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
