"""Synthetic TLS/Nginx wire tests. No SDK, real credentials or external endpoints."""
import http.client
import http.server
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from admission import admit, EXPECTED_SAN

HERE=Path(__file__).resolve().parent
NOW=datetime.now(timezone.utc)

def issue(name, issuer=None, ca=False, sans=(), eku=None, expired=False):
    key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    issuer_cert, issuer_key = issuer if issuer else (None,key)
    b=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_cert.subject if issuer_cert else subject)
       .public_key(key.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(NOW-timedelta(days=2)).not_valid_after(NOW+timedelta(days=-1 if expired else 2))
       .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
       .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False),critical=True))
    b=b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
    b=b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),critical=False)
    if sans: b=b.add_extension(x509.SubjectAlternativeName(list(sans)),critical=False)
    if eku is not None: b=b.add_extension(x509.ExtendedKeyUsage(eku),critical=False)
    return b.sign(issuer_key,hashes.SHA256()),key

def pem(cert): return cert.public_bytes(serialization.Encoding.PEM)

def save(root,name,pair,chain=()):
    cert,key=pair
    (root/(name+'.pem')).write_bytes(pem(cert)+b''.join(pem(c) for c in chain))
    p=root/(name+'.key');p.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));p.chmod(0o600)

class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def reply(self,status,body=b''):
        self.send_response(status);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)

class UnixServer(socketserver.UnixStreamServer): pass

class Wire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid()==0: raise RuntimeError('Run unprivileged only')
        cls.tmp=tempfile.TemporaryDirectory(prefix='mas-mtls-');cls.addClassCleanup(cls.tmp.cleanup)
        p=Path(cls.tmp.name);cls.p=p; p.chmod(0o700)
        root=issue('Synthetic root',ca=True); inter=issue('Synthetic connectors',root,ca=True); other=issue('Other intermediate',root,ca=True); alien=issue('Alien root',ca=True)
        cls.inter=inter[0]; (p/'ca.pem').write_bytes(pem(root[0])+pem(inter[0]));(p/'root.pem').write_bytes(pem(root[0]))
        import ipaddress
        save(p,'server',issue('Synthetic server',root,sans=[x509.IPAddress(ipaddress.ip_address('127.0.0.1'))],eku=[ExtendedKeyUsageOID.SERVER_AUTH]))
        for name,iss,san,eku,expired in [
          ('good',inter,EXPECTED_SAN,[ExtendedKeyUsageOID.CLIENT_AUTH],False),
          ('wrong_san',inter,'other.example',[ExtendedKeyUsageOID.CLIENT_AUTH],False),
          ('no_san',inter,None,[ExtendedKeyUsageOID.CLIENT_AUTH],False),
          ('no_eku',inter,EXPECTED_SAN,None,False),
          ('wrong_eku',inter,EXPECTED_SAN,[ExtendedKeyUsageOID.SERVER_AUTH],False),
          ('other_inter',other,EXPECTED_SAN,[ExtendedKeyUsageOID.CLIENT_AUTH],False),
          ('alien',alien,EXPECTED_SAN,[ExtendedKeyUsageOID.CLIENT_AUTH],False),
          ('expired',inter,EXPECTED_SAN,[ExtendedKeyUsageOID.CLIENT_AUTH],True)]:
            pair=issue(name,iss,sans=[x509.DNSName(san)] if san else [],eku=eku,expired=expired)
            save(p,name,pair,[iss[0]]);setattr(cls,name+'_leaf',pair[0])
        cls.calls=[]
        class Auth(Quiet):
            def do_GET(self):
                values=self.headers.get_all('X-MAS-Peer-Cert') or []
                ok=self.path=='/verify' and self.headers.get_all('X-MAS-TLS-Verified')==['SUCCESS'] and len(values)==1 and admit(values[0],cls.inter)
                self.reply(204 if ok else 403)
            do_POST=do_GET
        class Mock(Quiet):
            def do_POST(self):
                body=self.rfile.read(int(self.headers.get('Content-Length','0')))
                cls.calls.append((dict(self.headers),body));self.reply(200,b'FIXTURE_OK')
        for name,handler in [('auth',Auth),('mock',Mock)]:
            srv=UnixServer(str(p/(name+'.sock')),handler);th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
            cls.addClassCleanup(srv.server_close);cls.addClassCleanup(srv.shutdown)
        with socket.socket() as s:s.bind(('127.0.0.1',0));cls.port=s.getsockname()[1]
        cfg=(HERE/'nginx-mtls-loopback.conf.template').read_text().replace('@PORT@',str(cls.port)).replace('@MOCK@',str(p/'mock.sock')).replace('@AUTH@',str(p/'auth.sock'))
        (p/'nginx.conf').write_text(cfg)
        args=['/usr/sbin/nginx','-p',str(p)+'/', '-c',str(p/'nginx.conf')]
        subprocess.run(args+['-t'],check=True,capture_output=True,timeout=5)
        proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def stop():
            if proc.poll() is None:proc.terminate()
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
        cls.addClassCleanup(stop)
        for _ in range(50):
            if proc.poll() is not None:raise RuntimeError('Nginx exited')
            try:
                with socket.create_connection(('127.0.0.1',cls.port),timeout=.1): break
            except OSError:time.sleep(.02)
        else:raise RuntimeError('Nginx not ready')
    def request(self,name='good',method='POST',path='/mcp',headers=None):
        ctx=ssl.create_default_context(cafile=str(self.p/'root.pem'))
        if name:ctx.load_cert_chain(str(self.p/(name+'.pem')),str(self.p/(name+'.key')))
        c=http.client.HTTPSConnection('127.0.0.1',self.port,context=ctx,timeout=3)
        try:
            c.request(method,path,body=b'{}',headers={'Content-Type':'application/json',**(headers or {})});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def denied(self,name,**kw):
        before=len(self.calls)
        try:self.assertGreaterEqual(self.request(name,**kw)[0],400)
        except ssl.SSLCertVerificationError:raise
        except (ssl.SSLError,ConnectionError):pass
        self.assertEqual(len(self.calls),before)
    def test_valid(self):self.assertEqual(self.request(),(200,b'FIXTURE_OK'))
    def test_no_cert(self):self.denied(None)
    def test_unknown_root(self):self.denied('alien')
    def auth_denied(self,name):
        before=len(self.calls);self.assertEqual(self.request(name)[0],403);self.assertEqual(len(self.calls),before)
    def test_wrong_san(self):self.auth_denied('wrong_san')
    def test_no_san(self):self.auth_denied('no_san')
    def test_wrong_eku(self):self.denied('wrong_eku')
    def test_no_eku(self):self.auth_denied('no_eku')
    def test_other_intermediate(self):self.auth_denied('other_inter')
    def test_expired(self):self.denied('expired')
    def test_spoof(self):
        before=len(self.calls)
        self.assertEqual(self.request('wrong_san',headers={'X-MAS-Peer-Cert':quote(pem(self.good_leaf).decode(),safe=''),'X-MAS-TLS-Verified':'SUCCESS'})[0],403)
        self.assertEqual(len(self.calls),before)
    def test_authorizer_unavailable(self):
        sock=self.p/'auth.sock'; backup=self.p/'auth.off';before=len(self.calls)
        sock.rename(backup)
        try:self.assertGreaterEqual(self.request()[0],500)
        finally:backup.rename(sock)
        self.assertEqual(len(self.calls),before)
        self.assertEqual(self.request(),(200,b'FIXTURE_OK'))
    def test_internal_path(self):self.denied('good',path='/_mas_internal_admission')
    def test_origin(self):self.denied('good',headers={'Origin':'https://example.invalid'})
    def test_query(self):self.denied('good',path='/mcp?x=1')
    def test_method(self):self.denied('good',method='GET')
    def test_host(self):self.denied('good',headers={'Host':'example.invalid'})
    def test_headers_not_forwarded(self):
        self.assertEqual(self.request(headers={'X-MAS-Peer-Cert':'CANARY','X-MAS-TLS-Verified':'CANARY','Authorization':'CANARY','X-Forwarded-For':'CANARY'}),(200,b'FIXTURE_OK'))
        headers,body=self.calls[-1];self.assertNotIn('CANARY',str(headers));self.assertEqual(body,b'{}')
    def test_malformed_certificate(self):self.assertFalse(admit('invalid',self.inter))

if __name__=='__main__':unittest.main(verbosity=2)
