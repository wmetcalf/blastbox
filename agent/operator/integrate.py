"""Apply the adapter to a disposable copy of the existing Qt operator source."""
from pathlib import Path
import shutil
import sys


def integrate(package):
    changes = {}
    for name, replacements in {
        'discovery.py': [
            ("    return [str(path) for path in profiles if path.is_file()] or [str(path) for path in profiles]",
             """    from .pull_status import profiles as pull_profiles
    pull = pull_profiles(home)
    if pull:
        profiles = pull + profiles
        return [str(p) for p in profiles if p in pull or p.is_file()]
    return [str(path) for path in profiles if path.is_file()] or [str(path) for path in profiles]""")],
        'client.py': [
            ('        self.endpoint_path = endpoint_path', '''        self.endpoint_path = endpoint_path
        from pathlib import Path
        self.pull = Path(endpoint_path).name == "operator-status.json"'''),
            ('        connection = None', '''        if self.pull:
            if method != 'GET':
                raise OperatorError('This pull agent only reports status')
            from .pull_status import read_status
            return read_status(self.endpoint_path)
        connection = None''')],
        'app.py': [
            ("args.endpoint or discover_endpoints()", "args.endpoint or [p for p in discover_endpoints() if Path(p).is_file()]"),
            ('start_polling=not args.demo)', """start_polling=not args.demo)
    window.discover_pull = not args.endpoint and not args.demo""")],
        'widgets.py': [
            ("{count} node {connection}", "{count} engine link {connection}"),
            ("        self.host_label.setText(f", '''        from .pull_status import host_summary
        summary = None if self.demo else host_summary(self.snapshots, self.freshness)
        self.host_label.setText(summary or f'''),
            (" services live'))", " status reports current'))"),
            ("    if counts['unavailable']:", """    from .pull_status import mixed_service_summary
    mixed = mixed_service_summary(snapshots, freshness)
    if mixed:
        from .pull_status import host_summary
        return WARNING, host_summary(snapshots, freshness) + ' · ' + mixed
    if counts['unavailable']:"""),
            ('    def poll(self):', """    def poll(self):
        if getattr(self, 'discover_pull', False):
            from pathlib import Path
            from .discovery import discover_endpoints
            for path in discover_endpoints():
                if path not in self.endpoints and Path(path).is_file():
                    self.endpoints.append(str(path))
                    self.freshness[str(path)] = 'connecting'"""),
            ('        self.snapshots[endpoint] = data', '''        if endpoint.endswith('/operator-status.json') and endpoint not in self.snapshots and data.get('engines'):
            self.selected = (endpoint, data['engines'][0]['id'])
        self.snapshots[endpoint] = data'''),
            ("        self.freshness[endpoint] = 'fresh'\n        self.received[endpoint] = time.monotonic()",
             """        self.freshness[endpoint] = 'fresh'
        self.received[endpoint] = time.monotonic()
        if endpoint.endswith('/operator-status.json'):
            self.received[endpoint] -= data['pull_age']
            if not data['pull_fresh']:
                self.freshness[endpoint] = 'stale'"""),
            ('        self.save_policy.setEnabled(usable', '''        if endpoint and endpoint.endswith('/operator-status.json'):
            self.policy_label.setText('Read-only pull agent')
            self.control_note.setText('This agent reports activity here. Local controls are unavailable.')
        self.save_policy.setEnabled(usable''')]
    }.items():
        path = package / name
        source = path.read_text()
        for old, new in replacements:
            if source.count(old) != 1:
                raise ValueError('Unsupported operator revision in ' + name)
            source = source.replace(old, new.rstrip())
        compile(source, str(path), 'exec')
        changes[path] = source
    shutil.copyfile(Path(__file__).with_name('pull_status.py'), package / 'pull_status.py')
    for path, source in changes.items():
        path.write_text(source)


if __name__ == '__main__':
    integrate(Path(sys.argv[1]))
