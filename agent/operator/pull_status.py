"""Read-only BlastboxOperator source adapter. No loopback API or agent credentials."""
from datetime import datetime, timezone
from pathlib import Path
import re
import socket
import time


def profiles(home):
    roots = (home / 'Library/Application Support/blastbox-agent/state',
             home / '.local/state/blastbox-agent')
    return [root / 'operator-status.json' for root in roots
            if (root / 'operator-status.json').is_file()]


def project(snapshot, now):
    if snapshot.get('schema') != 1:
        raise ValueError('Update the local operator to read this agent version')
    stale = not -3 <= now - snapshot['at'] <= 8
    link = snapshot['connection']
    if link not in ('connected', 'connecting', 'stopped', 'reconnecting'):
        raise ValueError('Unknown connection state')
    if stale:
        link = 'stale'
    host = {'name': socket.gethostname()}
    resources = snapshot.get('resources')
    if resources and not stale:
        host.update(cpu_percent=resources['cpu_percent'], memory_percent=resources['memory_percent'],
                    memory_total_mib=resources['memory_total_bytes'] / 1048576,
                    memory_used_mib=resources['memory_total_bytes'] * resources['memory_percent'] / 104857600)
    events = []
    for item in snapshot.get('events') or []:
        if (re.fullmatch(r'[A-Za-z0-9._-]{1,128}', item['id'])
                and item['outcome'] in ('done', 'failed', 'refused', 'lost', 'released')):
            events.append(dict(engine=item['engine'], at=item['at'], event=item['id'], status=item['outcome']))
    engines = []
    expiry = datetime.fromisoformat(snapshot['certificate_expires'].replace('Z', '+00:00'))
    for entry in snapshot['engines']:
        name = entry['name']
        connection = link
        state = 'unavailable'
        if link in ('stale', 'stopped'):
            reason = 'Agent stopped updating. Check the pull service and enrollment.'
        elif expiry.timestamp() <= now:
            reason = 'Certificate expired. Check automatic enrollment.'
        elif link != 'connected':
            reason = 'Waiting for a coordinator heartbeat. Check the network.'
        elif snapshot['update_required']:
            reason = 'Update the agent to resume pulling jobs.'
        elif snapshot.get('draining'):
            state, reason = 'draining', 'Stopping after active jobs finish.'
        elif not snapshot['claim']:
            state, reason = 'paused', 'Observation only. Job claiming is disabled.'
        elif not entry['selftest_ok']:
            reason = 'Engine check failed. Run the agent doctor and probe.'
        elif entry['busy']:
            state, reason = 'running', f"{entry['busy']} of {entry['slots']} slots in use."
        elif (snapshot.get('polls') or {}).get(name) is False:
            connection, reason = 'reconnecting', 'Job poll failed. Retrying automatically.'
        elif not (snapshot.get('polls') or {}).get(name):
            state, reason = 'connecting', 'Heartbeat received. Waiting for a recent job poll.'
        else:
            state, reason = 'idle', 'Connected and polling for jobs.'
        if snapshot['last_heartbeat'] > 0:
            beat = datetime.fromtimestamp(snapshot['last_heartbeat']).strftime('%H:%M:%S')
            reason += f'  Heartbeat {beat}.'
        reason += f'  Certificate expires {expiry.astimezone(timezone.utc):%Y-%m-%d}.'
        last = next((e for e in reversed(events) if e['engine'] == name), None)
        if last:
            reason += f"  Last job {last['event'][:8]} ({last['status']})."
        engines.append(dict(id=name, name='William Tells' if name == 'williamtells' else name,
                            state=state, connection=connection, reason=reason,
                            backend=entry['sandbox'], capabilities=[]))
    return dict(pull_fresh=link not in ('stale', 'stopped'), pull_age=max(0, now - snapshot['at']),
                host=host, engines=engines, events=events, policy={'mode': 'Read only'})


def read_status(path):
    from .private_files import read_private_json
    return project(read_private_json(Path(path), maximum=262144), time.time())


def mixed_service_summary(snapshots, freshness):
    """Name both sides of a partial outage involving a ready pull agent."""
    active = []
    down = []
    for path, data in snapshots.items():
        if freshness.get(path) != 'fresh':
            continue
        for engine in data.get('engines') or []:
            name = ' '.join(str(engine.get('name') or 'Engine').split())[:48]
            if engine.get('state') == 'unavailable':
                down.append(name)
            elif (str(path).endswith('/operator-status.json')
                  and engine.get('connection') == 'connected'
                  and engine.get('state') in ('idle', 'running')):
                active.append(name)
    if active and down:
        return f"{active[0]} online · {down[0]} unavailable"
    return None


def host_summary(snapshots, freshness):
    """Distinguish outbound worker health from local status delivery."""
    if not any(str(p).endswith('/operator-status.json') for p in freshness):
        return None
    ready = total = unknown = 0
    online = False
    for path, quality in freshness.items():
        engines = snapshots.get(path, {}).get('engines') or []
        if quality != 'fresh' or not engines:
            unknown += 1
            continue
        for engine in engines:
            total += 1
            if (engine.get('connection') == 'connected'
                    and engine.get('state') in ('idle', 'running')):
                ready += 1
                if str(path).endswith('/operator-status.json'):
                    online = True
    status = 'Host online' if online else 'Pull readiness unconfirmed'
    if total:
        status += f' · {ready}/{total} engines active'
    if unknown:
        status += f' · {unknown} service' + ('s' if unknown != 1 else '') + ' unconfirmed'
    return status
