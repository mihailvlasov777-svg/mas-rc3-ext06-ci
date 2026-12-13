"""Synthetic CI-only adapter, not production launcher. No external bind."""
import os, socket, sys
from pathlib import Path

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
    require_context()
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
    server.run()
    if not server.started: raise RuntimeError('SDK_NOT_STARTED')

if __name__ == '__main__': main()
