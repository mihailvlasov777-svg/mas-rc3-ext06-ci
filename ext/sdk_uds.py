"""Synthetic CI-only adapter, not production launcher. No external bind."""
import os, socket, sys
from pathlib import Path

# Only fixed synthetic diagnostic metadata may be exported. Never log exception
# messages, request values, certificates, environment, paths or source text.
_DIAG_FILES = {'native_seam.py', 'sdk_uds.py', 'test_mtls.py', 'sdk_child.py',
               'server.py', 'lab_core.py', 'assert_contract.py', 'admission.py'}
_DIAG_TYPES = {'AssertionError', 'RuntimeError', 'ValueError', 'TypeError',
               'ImportError', 'ModuleNotFoundError', 'AttributeError', 'OSError',
               'PermissionError', 'FileNotFoundError', 'CalledProcessError',
               'TimeoutError', 'ConnectError', 'HTTPStatusError', 'SSLError',
               'ExceptionGroup', 'ReadTimeout', 'RemoteProtocolError',
               'McpError', 'ConnectionRefusedError', 'KeyError'}
_DIAG_PHASES = {'ENTRY', 'CONTEXT', 'INVENTORY', 'FIXTURE', 'SOCKET',
                'CLIENT', 'NEGATIVE', 'FREEZE', 'APP', 'SERVE'}
def phase(component, value):
    if component not in {'NATIVE', 'SDK'} or value not in _DIAG_PHASES:
        raise ValueError('DIAGNOSTIC_LABEL')
    print(f'EXT06_DIAG_{component} PHASE {value}', flush=True)

def report_failure(component, exc):
    if component not in {'NATIVE', 'SDK'}:
        return
    pending = [exc]
    seen = set()
    while pending and len(seen) < 6:
        e = pending.pop(0)
        if id(e) in seen:
            continue
        seen.add(id(e))
        kind = type(e).__name__
        if kind not in _DIAG_TYPES:
            kind = 'Other'
        location, line = 'unknown', 0
        tb = e.__traceback__
        while tb is not None:
            filename = Path(tb.tb_frame.f_code.co_filename).name
            if filename in _DIAG_FILES and 0 < tb.tb_lineno <= 99999:
                location, line = filename, tb.tb_lineno
            tb = tb.tb_next
        print(f'EXT06_DIAG_{component} ERROR {kind} {location}:{line}', flush=True)
        if isinstance(e, BaseExceptionGroup):
            pending.extend(e.exceptions[:6])
        if e.__cause__ is not None:
            pending.append(e.__cause__)
        elif e.__context__ is not None:
            pending.append(e.__context__)


def require_context():
    if os.geteuid() == 0 or sys.platform != 'linux':
        raise RuntimeError('UNPRIVILEGED_LINUX_REQUIRED')
    if Path('/proc/1/comm').read_text().strip() != 'systemd':
        raise RuntimeError('SYSTEMD_REQUIRED')
    if '0::/system.slice/mas-rc3-ext06.service' not in Path('/proc/self/cgroup').read_text().splitlines():
        raise RuntimeError('UNIT_REQUIRED')
    if {n for _, n in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('PRIVATE_NETWORK_REQUIRED')
    if os.environ.get('MAS_LAB_MODE') != 'local' or not os.environ.get('MAS_LAB_LEASE_END_NS'):
        raise RuntimeError('LOCAL_LEASE_REQUIRED')

def main():
    phase('SDK', 'CONTEXT')
    require_context()
    phase('SDK', 'APP')
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root/'rc3/lab'))
    from server import create_app
    import uvicorn
    p = Path(sys.argv[1])
    if p.name != 'mock.sock' or p.exists() or not p.parent.is_dir() or p.parent.stat().st_uid != os.getuid():
        raise RuntimeError('SOCKET_PATH_REFUSED')
    os.umask(0o077)
    config = uvicorn.Config(create_app(), uds=str(p), workers=1, http='h11', ws='none', proxy_headers=False,
        access_log=False, log_level='critical', backlog=16, limit_concurrency=8,
        h11_max_incomplete_event_size=8192, timeout_keep_alive=2, timeout_graceful_shutdown=1, lifespan='on')
    server = uvicorn.Server(config)
    phase('SDK', 'SERVE')
    server.run()
    if not server.started: raise RuntimeError('SDK_NOT_STARTED')

if __name__ == '__main__': main()
