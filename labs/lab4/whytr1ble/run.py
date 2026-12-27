"""Локальная лабораторная №4. Работает из распакованного каталога."""
import argparse
import os
import pwd
from pathlib import Path
import select
import shlex
import shutil
import signal
import socket
import subprocess as sp
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time

src = Path(__file__).resolve().parent
url = 'https://localhost:8443/'
client = 'curl -q -4 --noproxy "*" --max-time 6 -sS --resolve localhost:8443:127.0.0.1'
trusted = client + ' --cacert root.crt'
verify = 'openssl verify -purpose sslserver -verify_hostname localhost -CAfile root.crt -untrusted inter.crt'


def run(cmd, code=0, expect=(), keys=False, pause=False, lines=None):
    print('\n$', 'SSLKEYLOGFILE=keys.log ' * keys + ('(sleep 1) | ' if pause else '') + cmd, flush=True)
    env = os.environ.copy()
    if keys:
        env['SSLKEYLOGFILE'] = 'keys.log'
    with sp.Popen(shlex.split(cmd), env=env, stdin=sp.PIPE, stdout=sp.PIPE,
                  stderr=sp.STDOUT, text=True) as proc:
        if pause:
            time.sleep(1)
        out = proc.communicate(timeout=30)[0]
    print('\n'.join(out.splitlines()[:lines]) if lines else out.rstrip())
    print('[exit %d]' % proc.returncode)
    if proc.returncode != code or any(x.lower() not in out.lower() for x in expect):
        raise RuntimeError((cmd, code, expect))
    return out


def pki():
    for name in ['root', 'inter', 'server', 'revoked', 'other']:
        bits = 3072 if name in ('root', 'inter', 'other') else 2048
        run(f'openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:{bits} -out {name}.key')
        Path(name+'.key').chmod(0o600)
    for name, key, depth, serial in [('root','root',1,1), ('zero','root',0,2), ('other','other',1,3)]:
        run(f'openssl req -new -x509 -key {key}.key -days 3650 -sha256 -set_serial {serial} '
            f'-subj "/CN=Lab {key} CA" -addext basicConstraints=critical,CA:TRUE,pathlen:{depth} '
            f'-addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash -out {name}.crt')
    run('openssl req -new -key inter.key -subj "/CN=Lab Intermediate" -out inter.csr')
    run('openssl x509 -req -in inter.csr -CA root.crt -CAkey root.key -set_serial 10 '
        '-sha256 -days 1825 -extfile ca.cnf -extensions inter -out inter.crt')
    for path, value in [('index.txt',''), ('serial','1000\n'), ('crlnumber','01\n')]:
        Path(path).write_text(value)
    for name in ['server', 'revoked']:
        run(f'openssl req -new -key {name}.key -subj /CN=localhost -out {name}.csr')
        run(f'openssl ca -config ca.cnf -batch -extensions leaf -in {name}.csr -notext -out {name}.crt')
    Path('fullchain.pem').write_bytes(Path('server.crt').read_bytes()+Path('inter.crt').read_bytes())
    for name in ['root','zero','inter','server']:
        run(f'openssl x509 -in {name}.crt -noout -text')
    run(verify+' server.crt', expect=['OK'])
    print('Негативный тест — неполная цепочка')
    run('openssl verify -CAfile root.crt server.crt', 2, ['unable to get local issuer'])
    print('Негативный тест — вариант 2')
    run(verify.replace('root.crt','zero.crt')+' server.crt', 2, ['path length constraint exceeded'])
    print('Негативный тест — через 400 суток')
    run(verify+f' -attime {int(time.time())+400*86400} server.crt', 2, ['certificate has expired'])
    run(verify+' revoked.crt')
    run('openssl ca -config ca.cnf -revoke revoked.crt')
    run('openssl ca -config ca.cnf -gencrl -out inter.crl')
    run('openssl crl -in inter.crl -noout -text')
    check = verify+' -crl_check -CRLfile inter.crl '
    run(check+'server.crt')
    print('Негативный тест — отзыв')
    run(check+'revoked.crt', 2, ['certificate revoked'])


def relay(listener):
    # Один сеанс. Только пересылка байтов без завершения TLS.
    with listener.accept()[0] as c, socket.create_connection(('127.0.0.1',8443)) as s, open('stream.txt','w') as f:
        while True:
            ready = select.select([c,s],[],[],8)[0]
            if not ready:
                raise TimeoutError()
            for sock in ready:
                try:
                    data = sock.recv(8192)
                except ConnectionResetError:
                    print("TCP RST при завершении потока")
                    return
                if not data:
                    return
                print('I' if sock is c else 'O', '000000', data.hex(' '), file=f)
                (s if sock is c else c).sendall(data)


def capture(raw, bad):
    name = 'zero' if bad else 'normal'
    path = name+'.pcapng'
    Path('keys.log').unlink(missing_ok=True)
    def request(extra):
        cmd = client+' --curves P-256 '+extra+' --cacert '+('zero' if bad else 'root')+'.crt '+url
        run(cmd, 60 if bad else 0, ['path length constraint exceeded' if bad else 'tls13 ok'], keys=True)
    if raw:
        cmd = f'tcpdump -Z {pwd.getpwuid(os.getuid()).pw_name} -i lo -U -w {name}.pcap tcp port 8443'
        print('$', cmd)
        with sp.Popen(shlex.split(cmd)) as cap:
            try:
                time.sleep(1)
                if cap.poll() is not None:
                    raise RuntimeError('tcpdump')
                request('')
                time.sleep(1)
            finally:
                cap.send_signal(signal.SIGINT)
        path = name+'.pcap'
    else:
        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            listener.settimeout(8)
            worker = pool.submit(relay,listener)
            request('--connect-to localhost:8443:127.0.0.1:'+str(listener.getsockname()[1]))
            worker.result()
        run(f'text2pcap -D -T 50000,8443 -4 127.0.0.1,127.0.0.1 stream.txt {path}')
    labels = sorted({line.split()[0] for line in Path('keys.log').read_text().splitlines() if line and not line.startswith('#')})
    print('Метки SSLKEYLOGFILE', labels)
    if not bad and len(labels)<5:
        raise RuntimeError('SSLKEYLOGFILE')
    base = f'tshark -n -r {path} -d tcp.port==8443,tls '
    fields = '-T fields -E header=y -e frame.number -e tcp.srcport -e tls.record.content_type -e tls.handshake.type'
    run(base+'-Y tls '+fields+' -e tls.record.opaque_type')
    dec = base+'-o tls.keylog_file:keys.log '
    run(dec+'-Y tls '+fields+' -e tls.alert_message.desc -e http.response.code')
    run(dec+'-Y "tls.handshake.type == 2" -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group',expect=['0x1302','23'])
    run(dec+'-Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name',expect=['localhost'])
    run(dec+'-Y "tls.handshake.type == 11" -T fields -e x509ce.dNSName -e x509ce.iPAddress',expect=['localhost'])
    run(dec+'-Y "tls.handshake.type == 15" -T fields -e tls.handshake.sig_hash_alg',expect=['0x0804'])
    if not bad:
        run(dec+'-Y http.response -T fields -e http.response.code',expect=['200'])


def main(raw):
    for cmd in ['date -u','openssl version','curl -V','nginx -v','tshark -v','tcpdump --version']:
        run(cmd, lines=2)
    pki()
    nginx = 'nginx -e stderr -p ./ -c lab4.conf'
    run(nginx+' -t')
    print('$',nginx)
    with sp.Popen(shlex.split(nginx)) as server:
        try:
            time.sleep(.5)
            if server.poll() is not None:
                raise RuntimeError('nginx')
            run(trusted+' -v '+url,expect=['200 OK','TLSv1.3','tls13 ok'])
            for label,cmd,error in [
                ('без корня',client+' '+url,'issuer'),
                ('чужой корень',client+' --cacert other.crt '+url,'issuer'),
                ('вне SAN',trusted+' https://127.0.0.2:8443/','127.0.0.2')]:
                print('Негативный тест —',label)
                run(cmd,60,[error])
            print('Негативный тест — TLS 1.2')
            run('openssl s_client -connect 127.0.0.1:8443 -servername localhost -tls1_2 -verify_return_error -CAfile root.crt',1,['protocol version','70'],pause=True)
            capture(raw,False)
            print('Негативный тест — ограничение корня в HTTPS')
            capture(raw,True)
        finally:
            server.terminate()
            server.wait(timeout=5)
    for pattern in ['*.crt','*.crl','*.pcap*']:
        for path in Path('.').glob(pattern):
            shutil.copyfile(path, dest/path)
    print('PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--tcpdump',action='store_true')
    parser.add_argument('--out',default='fresh')
    args = parser.parse_args()
    dest = Path(args.out).resolve()
    dest.mkdir()
    os.umask(0o077)
    for var in ['SSLKEYLOGFILE','CURL_CA_BUNDLE','SSL_CERT_FILE','SSL_CERT_DIR']:
        os.environ.pop(var,None)
    with tempfile.TemporaryDirectory(prefix='lab4-') as tmp:
        for config in ['ca.cnf','lab4.conf']:
            shutil.copy(src/config,tmp)
        os.chdir(tmp)
        main(args.tcpdump)
