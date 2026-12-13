"""New tests only. Same private namespace; no public TLS, no production data."""
import asyncio, http.client, importlib.metadata, json, os, signal, socket, ssl, subprocess, sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sdk_uds import require_context, phase, report_failure
ROOT=Path(__file__).resolve().parents[1]
BUILD='f'*32
CANARY='MAS_EXT06_SYNTHETIC_4CA9'

def check(ok,label):
    if not ok: raise RuntimeError(label)

def raw(p,port,body,extra=(),cert='good'):
    ctx=ssl.create_default_context(cafile=str(p/'root.pem'))
    if cert: ctx.load_cert_chain(str(p/(cert+'.pem')),str(p/(cert+'.key')))
    c=http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=4)
    try:
        c.putrequest('POST','/mcp',skip_accept_encoding=True)
        c.putheader('Content-Type','application/json');c.putheader('Content-Length',str(len(body)))
        for k,v in extra: c.putheader(k,v)
        c.endheaders(body);r=c.getresponse();data=r.read(65537)
        check(len(data)<=65536 and CANARY.encode() not in data and CANARY not in repr(r.getheaders()),'WIRE_LEAK_OR_LIMIT')
        return r.status,data
    finally:c.close()

async def real_client(p,port):
    import httpx
    from mcp import ClientSession, types
    from mcp.client.streamable_http import streamable_http_client
    from assert_contract import check_schema,check_result
    ctx=ssl.create_default_context(cafile=str(p/'root.pem'))
    ctx.load_cert_chain(str(p/'good.pem'),str(p/'good.key'))
    check=unittest.TestCase()
    async with asyncio.timeout(18):
        async with httpx.AsyncClient(verify=ctx,trust_env=False,timeout=5) as client:
            async with streamable_http_client(f'https://127.0.0.1:{port}/mcp',httpx_client=client) as streams:
                read,write,_=streams
                async with ClientSession(read,write,client_info=types.Implementation(name='mas-ext06-ci',version='1')) as session:
                    init=await session.initialize();check.assertTrue(init.protocolVersion)
                    tools=(await session.list_tools()).tools
                    check.assertEqual({t.name for t in tools},{'mas_lab_health','mas_lab_cpl'})
                    for t in tools:
                        obj=t.model_dump(mode='json',by_alias=True,exclude_none=True)
                        check.assertIs(obj['annotations']['readOnlyHint'],True)
                        schema=check_schema(check,obj,BUILD)
                        out=(await session.call_tool(t.name,arguments={})).model_dump(mode='json',by_alias=True,exclude_none=True)
                        check_result(check,out,schema,t.name,BUILD)
    print('EXT06_REAL_SDK_MTLS_PASS',flush=True)

def main():
    phase('NATIVE', 'CONTEXT')
    require_context()
    phase('NATIVE', 'INVENTORY')
    check(importlib.metadata.version('mcp')=='1.30.0','SDK_PIN')
    sys.path.insert(0,str(ROOT/'rc3/lab'))
    from sdk_child import inventory
    inventory()
    phase('NATIVE', 'FIXTURE')
    import test_mtls as tls
    proc=None; active=None
    try:
        tls.Wire.setUpClass();p=tls.Wire.p;port=tls.Wire.port
        phase('NATIVE', 'SOCKET')
        (p/'mock.sock').rename(p/'old.sock')
        proc=subprocess.Popen([sys.executable,'-I','-B',str(ROOT/'ext/sdk_uds.py'),str(p/'mock.sock')],stdin=subprocess.DEVNULL,close_fds=True)
        for _ in range(100):
            check(proc.poll() is None,'SDK_EXIT')
            if (p/'mock.sock').exists():break
            time.sleep(.05)
        else: raise RuntimeError('SDK_SOCKET_NOT_READY')
        phase('NATIVE', 'CLIENT')
        asyncio.run(real_client(p,port))
        phase('NATIVE', 'NEGATIVE')
        body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
        for extra in [(('Content-Encoding','gzip'),),(('MCP-Session-Id','fixture'),),(('Accept','application/json, text/event-stream'),('Accept','application/json, text/event-stream'))]:
            check(raw(p,port,body,extra)[0]>=400,'FORBIDDEN_HEADER_ACCEPTED')
        check(raw(p,port,body,(('MCP-Protocol-Version',CANARY),))[0]>=400,'CANARY_ACCEPTED')
        check(raw(p,port,body,cert='wrong_san')[0]>=400,'WRONG_SAN_ACCEPTED')
        print('EXT06_NEGATIVE_SEAM_PASS',flush=True)
        # Freeze the actual ingress and leave an active accepted connection.
        phase('NATIVE', 'FREEZE')
        pid=int((p/'nginx.pid').read_text())
        check(pid>1 and int(Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[1])==os.getpid(),'NGINX_NOT_OWN_CHILD')
        active=socket.create_connection(('127.0.0.1',port),timeout=2)
        with_pid=os.pidfd_open(pid)
        try: signal.pidfd_send_signal(with_pid,signal.SIGSTOP)
        finally: os.close(with_pid)
        print('EXT06_READY_FROZEN_INGRESS',flush=True)
        # No self-termination here. The external systemd observer must prove cleanup.
        while True: time.sleep(1)
    finally:
        if active is not None:active.close()
        if proc is not None:
            if proc.poll() is None:proc.kill()
            proc.wait(timeout=5)
        tls.Wire.doClassCleanups()

if __name__=='__main__':
    phase('NATIVE', 'ENTRY')
    try:
        main()
    except Exception as exc:
        report_failure('NATIVE', exc)
        sys.exit(1)
