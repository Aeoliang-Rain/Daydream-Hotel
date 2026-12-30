FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
FROM base AS verify
COPY incoming /incoming
COPY args.json release.py /
RUN --network=none python -I -B - <<'PY'
import json, os, pathlib, subprocess
root = pathlib.Path('/stage')
root.mkdir(mode=0o700)
def release(*args):
    return json.loads(subprocess.check_output(['python', '-I', '-B', '/release.py', root, *args]))
flags = json.loads(pathlib.Path('args.json').read_text())
entry = release('stage', '/incoming', *flags)
release('activate', '--expect', 'empty', '--target', entry['id'],
        *(['--candidate'] if '--candidate' in flags else []))
assert release('verify')['id'] == entry['id']
payload = root / 'releases' / entry['id']
# The verified image layers are immutable and shared between distinct service UIDs.
for p in (payload, *payload.rglob('*')):
    p.chmod(0o555 if p.is_dir() or p.stat().st_mode & 0o100 else 0o444)
payload.rename('/opt/ddh')
print(entry['id'])
PY
FROM base
COPY --from=verify /opt/ddh/ /opt/ddh/
COPY runtime.py init.py routes.py nginx.conf /opt/
ENTRYPOINT ["python", "-I", "-B", "/opt/runtime.py"]
USER 11001:11001
