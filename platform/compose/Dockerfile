FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
FROM base AS verify
COPY incoming /incoming
COPY args.json release.py routes.py /
RUN --network=none python -I -B - <<'PY'
import hashlib, json, pathlib, runpy, subprocess
root = pathlib.Path('/stage')
root.mkdir(mode=0o700)
def release(*args):
    return json.loads(subprocess.check_output(['python', '-I', '-B', '/tools/release.py', root, *args]))
flags = json.loads(pathlib.Path('args.json').read_text())
checks = runpy.run_path('/release.py')['install_tools'](
    pathlib.Path('/incoming'), flags[flags.index('--pin') + 1], flags[flags.index('--version') + 1],
    '--candidate' in flags, pathlib.Path('/tools'))
for file in ('release.py', 'routes.py'):
    if hashlib.sha256(pathlib.Path('/', file).read_bytes()).hexdigest() != checks[file]:
        raise SystemExit('use the deployment scripts from this release')
entry = release('stage', '/incoming', *flags)
release('activate', '--expect', 'empty', '--target', entry['id'],
        *(['--candidate'] if '--candidate' in flags else []))
if release('verify')['id'] != entry['id']:
    raise SystemExit('release verification failed')
payload = root / 'releases' / entry['id']
# The verified image layers are immutable and shared between distinct service UIDs.
for p in (payload, *payload.rglob('*')):
    p.chmod(0o555 if p.is_dir() or p.stat().st_mode & 0o100 else 0o444)
payload.rename('/opt/ddh')
print(entry['id'])
PY
FROM base
COPY --from=verify /opt/ddh/ /opt/ddh/
COPY --from=verify --chmod=0444 /tools/routes.py /opt/routes.py
COPY runtime.py init.py nginx.conf /opt/
ENTRYPOINT ["python", "-I", "-B", "/opt/runtime.py"]
USER 11001:11001
