#!/usr/bin/env python3
"""End-to-end test with real network interfaces, in network namespaces.

    inet  relays, seed, an exit and a "clearnet" web server (45.45.45.45)
    nat   a home router that masquerades (no port mapping)
    lan   a relay behind that router
    cli   a client with a TUN interface
    tv    a device without our software, that uses the client as gateway

Needs root and pyroute2 (pip install pyroute2). Usage:
    go test -c -o /tmp/node.test ./internal/node
    netns-test.py dist/dwaalspoor-vpn /tmp/node.test
"""
import json, os, re, shutil, signal, subprocess, sys, time
from pyroute2 import IPRoute, NetNS, netns

BIN, LAB = os.path.abspath(sys.argv[1]), '/tmp/dwaalspoor-netns'
NS = ['inet', 'nat', 'lan', 'cli', 'tv']
procs, failed = {}, []

def sh(ns, cmd, timeout=60):
    r = subprocess.run(['nsenter', f'--net=/var/run/netns/dw-{ns}', *(['unshare', '-m', 'sh', '-c', f'mount --bind {LAB}/{ns}-resolv.conf /etc/resolv.conf; {cmd}'] if ns == 'cli' else ['sh', '-c', cmd])], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()

def check(name, ok, info=''):
    print(('ok    ' if ok else 'FAIL  ') + name + (f'   [{info}]' if info else ''), flush=True)
    if not ok: failed.append(name)

def cli(d, *a, timeout=60):
    return subprocess.run([BIN, '--dir', f'{LAB}/{d}', '--lang', 'en', *a], capture_output=True, text=True, timeout=timeout).stdout.strip()

def in_ns(ns, d, *a):
    r = subprocess.run(['nsenter', f'--net=/var/run/netns/dw-{ns}', BIN, '--dir', f'{LAB}/{d}', '--lang', 'en', *a], capture_output=True, text=True, timeout=90)
    return (r.stdout + r.stderr).strip()

def setup():
    for n in NS:
        try: netns.remove('dw-' + n)
        except OSError: pass
        netns.create('dw-' + n)
    ipr = IPRoute()
    def link(a, ia, addra, b, ib, addrb):
        ipr.link('add', ifname=ia, kind='veth', peer={'ifname': ib, 'net_ns_fd': 'dw-' + b})
        ipr.link('set', index=ipr.link_lookup(ifname=ia)[0], net_ns_fd='dw-' + a)
        for ns, i, ad in ((a, ia, addra), (b, ib, addrb)):
            with NetNS('dw-' + ns) as x:
                k = x.link_lookup(ifname=i)[0]
                x.addr('add', index=k, address=ad, prefixlen=24); x.link('set', index=k, state='up')
    for n in NS:
        with NetNS('dw-' + n) as x: x.link('set', index=1, state='up')
    link('inet', 'dw-i1', '10.99.1.1', 'cli', 'eth0', '10.99.1.2')
    link('inet', 'dw-i2', '10.99.2.1', 'nat', 'wan', '10.99.2.2')
    link('nat', 'dw-l', '192.168.77.1', 'lan', 'eth0', '192.168.77.2')
    link('cli', 'eth1', '192.168.50.1', 'tv', 'eth0', '192.168.50.2')
    with NetNS('dw-tv') as x: x.route('add', dst='0.0.0.0/0', gateway='192.168.50.1')
    with NetNS('dw-inet') as x: x.addr('add', index=1, address='45.45.45.45', prefixlen=32); x.addr('add', index=1, address='10.50.0.1', prefixlen=32)
    with NetNS('dw-cli') as x: x.route('add', dst='0.0.0.0/0', gateway='10.99.1.1')
    with NetNS('dw-lan') as x: x.route('add', dst='0.0.0.0/0', gateway='192.168.77.1')
    with NetNS('dw-nat') as x: x.route('add', dst='0.0.0.0/0', gateway='10.99.2.1')
    sh('nat', 'echo 1 > /proc/sys/net/ipv4/ip_forward; nft add table ip n; nft add chain ip n p "{ type nat hook postrouting priority 100; }"; nft add rule ip n p oifname wan masquerade; nft add chain ip n f "{ type filter hook forward priority 0; policy drop; }"; nft add rule ip n f ct state established,related accept; nft add rule ip n f iifname dw-l accept')
    sh('inet', 'echo 1 > /proc/sys/net/ipv4/ip_forward')

def node(ns, d, mode='run', *kv):
    p = f'{LAB}/{d}'; os.makedirs(p, exist_ok=True)
    cli(d, 'init', '--no-tun')
    for x in ('network.id=netns', 'network.identity_pow_bits=3', 'dev.allow_private_networks=true', 'listen.upnp=false', 'socks.enabled=false', 'tunnels.inbound_hops=2', 'tunnels.outbound_hops=2',
              'participate.bandwidth_mbit=500', 'node.log_level=debug', 'node.redact_logs=false', *kv):
        k, v = x.split('=', 1); cli(d, 'config', 'set', k, v)
    start(ns, d, mode)

def start(ns, d, mode='run'):
    log = open(f'{LAB}/{d}.log', 'a')
    cmd = f'exec {BIN} --dir {LAB}/{d} --lang en {mode}'
    if ns == 'cli': cmd = f'mount --bind {LAB}/cli-resolv.conf /etc/resolv.conf; {cmd}'
    procs[d] = subprocess.Popen(['nsenter', f'--net=/var/run/netns/dw-{ns}', 'unshare', '-m', 'sh', '-c', cmd], stdout=log, stderr=log)

def wait(name, f, secs=60):
    t = time.time()
    while time.time() - t < secs:
        try:
            v = f()
            if v: check(name, True, f'{time.time() - t:.1f}s'); return v
        except Exception: pass
        time.sleep(.5)
    check(name, False, 'timeout')

def status(ns, d): return json.loads(in_ns(ns, d, 'status', '--json'))

def leak(d='client', ns='cli'):
    o = in_ns(ns, d, '--json', 'leaktest')
    try: return json.JSONDecoder().raw_decode(o[o.index('{'):])[0]
    except ValueError: return {'verdict': o}

def networks():
    """The rest runs with private addresses, and then a tunnel may stay in one network. In a real one it may not, and only
    networks count where the node met somebody."""
    print('--- a network with public addresses')
    ip = lambda i: f'5.{10 + i}.0.1'
    with NetNS('dw-inet') as x: [x.addr('add', index=1, address=ip(i), prefixlen=32) for i in range(6)]
    public = lambda i, d, mode, *kv: node('inet', d, mode, f'listen.bind={ip(i)}', f'control.listen=127.0.0.1:{17650 + i}', 'dev.allow_private_networks=false', 'network.id=public', 'tunnels.inbound_hops=3', 'tunnels.outbound_hops=3', *kv)
    public(0, 'public0', 'seed')
    m = wait('first node', lambda: re.search(r':\d+#\w{52}', open(f'{LAB}/public0.log').read()))
    for i in range(1, 6): public(i, f'public{i}', 'run', f'network.seeds={ip(0)}{m[0]}', *(['participate.enabled=false'] if i == 5 else []))
    s = wait('a tunnel through three networks', lambda: (s := status('inet', 'public5'))['ready'] and s)
    check('it met them all by itself', s['available_networks'] >= 3, s['available_networks'])

def own_nodes(seed):
    hosts = subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-nat', sys.executable, '-m', 'http.server', '8088', '--bind', '192.168.77.1', '-d', f'{LAB}/nas'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs['nas'] = hosts
    procs['wan'] = subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-inet', sys.executable, '-m', 'http.server', '8090', '--bind', '10.99.2.1', '-d', f'{LAB}/nas'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    again = lambda ns, d: (in_ns(ns, d, 'restart'), time.sleep(3), wait(f'{d} back', lambda: status(ns, d)['ready']))
    get = lambda url, ns='cli', x='': sh(ns, f'curl -sS -m 15 {x} {url}')

    print('--- leak test')
    r = leak(); check('full mode: hidden', r['verdict'] == 'hidden' and r['ipv4']['state'] == 'hidden' and r['ipv4']['real'] == '10.99.1.2' and r['dns'] == 'tunnel' and r['kill_switch'], json.dumps(r))
    sh('cli', 'ip rule add pref 100 lookup main'); time.sleep(3)
    r = leak(); check('traffic around the tunnel is found', r['verdict'] == 'leak' and r['ipv4']['state'] == 'same', json.dumps(r.get('ipv4')))
    sh('cli', 'ip rule del pref 100')
    old = open(f'{LAB}/cli-resolv.conf').read(); open(f'{LAB}/cli-resolv.conf', 'w').write('nameserver 10.99.1.1\n'); time.sleep(6)
    r = leak(); check('DNS around the tunnel is found', r['verdict'] == 'leak' and r['dns'] == 'outside', json.dumps(r))
    open(f'{LAB}/cli-resolv.conf', 'w').write(old); time.sleep(5)

    print('--- gateway: a device without our software')
    check('closed without gateway', 'hallo' not in get('http://45.45.45.45/', 'tv', '-m 4'))
    in_ns('cli', 'client', 'gateway', 'on'); again('cli', 'client')
    o = in_ns('cli', 'client', 'gateway'); check('tells what to fill in', '192.168.50.1' in o and '198.18.77.53' in o, ' '.join(o.split())[:150])
    open(f'{LAB}/web-45.45.45.45.log', 'w').close(); open(f'{LAB}/dns.log', 'w').close()
    wait('device reaches the clearnet', lambda: 'hallo' in get('http://45.45.45.45/', 'tv'))
    log = open(f'{LAB}/web-45.45.45.45.log').read().strip('\0'); check('the web server sees the exit', 'GET' in log and '10.99.1.2' not in log and '192.168.50' not in log, log.split(' ')[0])
    dns = "python3 -c \"import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(20); n=sys.argv[2].encode().split(b'.'); s.sendto(b'ab\\x01\\0\\0\\x01\\0\\0\\0\\0\\0\\0'+b''.join(bytes([len(x)])+x for x in n)+b'\\0\\0\\x01\\0\\x01',(sys.argv[1],53)); r=s.recv(1500); print('.'.join(map(str,r[-4:])))\" "
    o = sh('tv', dns + '198.18.77.53 marty.dwaalspoor'); check('DNS of the gateway knows .dwaalspoor', o.startswith('198.19.'), o)
    check('device opens a .dwaalspoor site', 'hallo' in get(f'http://{o}/', 'tv'))
    o2 = sh('tv', dns + '8.8.8.8 marty.dwaalspoor'); check('a built-in DNS server is caught', o2 == o, o2)
    o = sh('tv', dns + '8.8.8.8 voorbeeld.test'); d = open(f'{LAB}/dns.log').read(); check('clearnet name, asked by the exit', o == '45.45.45.45' and '10.99.1.2' not in d and '192.168.50' not in d, d.strip('\0').split('\n')[0])
    o = get('http://45.45.45.45/big', 'tv', '-m 90 -o /dev/null -w "%{size_download} %{speed_download}"').split(); check('30 MB for the device', o[0] == '30000000', f'{float(o[-1]) * 8 / 1e6:.0f} Mbit/s' if len(o) == 2 else ' '.join(o))
    # The two firewall recipes from docs/home-network.md: Docker blocks forwarding, and so does ufw.
    sh('cli', 'nft add table ip fw; nft add chain ip fw f "{ type filter hook forward priority 0; policy drop; }"')
    check('a firewall that blocks forwarding', 'hallo' not in get('http://45.45.45.45/', 'tv', '-m 4'))
    sh('cli', 'nft add rule ip fw f oifname dwaal0 accept; nft add rule ip fw f iifname dwaal0 accept')
    check('the rules for Docker help', 'hallo' in get('http://45.45.45.45/', 'tv'))
    sh('cli', 'nft flush chain ip fw f; nft add rule ip fw f ct state established,related accept; nft add rule ip fw f oifname dwaal0 accept')
    check('and the one for ufw', 'hallo' in get('http://45.45.45.45/', 'tv')); sh('cli', 'nft delete table ip fw')
    check('device is counted', status('cli', 'client')['gateway_devices'] == 1)

    if os.getenv('HOOK'): # look around in the network of the client, for example with a browser
        return subprocess.run(['nsenter', '--net=/var/run/netns/dw-cli', *os.environ['HOOK'].split()])
    print('--- an exit of your own, and home')
    me, home = status('cli', 'client')['address'], status('lan', 'home')['address']
    in_ns('inet', 'server', 'config', 'set', 'exit.allow', me); again('inet', 'server')
    procs['exit'].kill(); procs['exit'].wait()
    in_ns('cli', 'client', 'mode', 'full', '--exit', 'marty.dwaalspoor')
    wait('own exit works, without a public one', lambda: 'hallo' in get('http://45.45.45.45/'), 90)
    check('and is not announced', not any('exit' in p['caps'] for p in json.loads(in_ns('inet', 'relay0', '--json', 'peers')) if p['hash'] == status('inet', 'server')['router']))
    for d in ['relay1']:
        in_ns('inet', d, 'config', 'set', 'socks.listen', '127.0.0.1:17999'); in_ns('inet', d, 'config', 'set', 'socks.enabled', 'true'); in_ns('inet', d, 'config', 'set', 'vpn.exit', 'marty.dwaalspoor'); again('inet', d)
    check('a stranger does not get in', 'hallo' not in (o := get('http://45.45.45.45/', 'inet', '--socks5-hostname 127.0.0.1:17999')), o)
    check('while that stranger can open the site', 'hallo' in get('http://marty.dwaalspoor/', 'inet', '--socks5-hostname 127.0.0.1:17999'))
    check('home network closed at first', 'nas' not in get('http://192.168.77.1:8088/', x='-m 4'))
    in_ns('lan', 'home', 'lan', 'share', '192.168.77.0/24', '--allow', me); again('lan', 'home')
    in_ns('cli', 'client', 'lan', 'reach', home, '192.168.77.0/24'); in_ns('cli', 'client', 'lan', 'reach', home, '192.168.77.0/24', '--as', '10.44.7.0/24'); in_ns('cli', 'client', 'config', 'set', 'lan.reach', f'{home} 192.168.77.0/24,{home} 192.168.77.0/24 10.44.7.0/24,{home} 10.99.2.0/24'); again('cli', 'client')
    print('      ' + in_ns('cli', 'client', 'lan', 'list').replace('\n', '\n      '))
    wait('the nas at home, on its own address', lambda: 'nas thuis' in get('http://192.168.77.1:8088/'), 90)
    check('and on another address', 'nas thuis' in get('http://10.44.7.1:8088/'))
    check('the device behind the gateway does not, it is a guest', 'nas' not in get('http://10.44.7.1:8088/', 'tv', '-m 5'))
    in_ns('cli', 'client', 'config', 'set', 'gateway.trusted', 'true'); again('cli', 'client')
    wait('until the owner trusts it', lambda: 'nas thuis' in get('http://10.44.7.1:8088/', 'tv'), 90)
    check('a network that is not shared stays closed', 'nas' not in get('http://10.99.2.1:8090/', x='-m 5'))
    in_ns('inet', 'relay1', 'config', 'set', 'lan.reach', f'{home} 192.168.77.0/24'); again('inet', 'relay1')
    check('a stranger does not get into the home network', 'nas' not in get('http://192.168.77.1:8088/', 'inet', '--socks5-hostname 127.0.0.1:17999'))

    print('--- the client crashes')
    procs['client'].kill(); procs['client'].wait(); time.sleep(1)
    check('nothing gets out from the device', 'hallo' not in (o := get('http://45.45.45.45/', 'tv', '-m 5')), o[:60])

def main():
    shutil.rmtree(LAB, ignore_errors=True); os.makedirs(LAB)
    open(f'{LAB}/cli-resolv.conf', 'w').write('nameserver 10.99.1.1\n')
    setup()
    os.makedirs(f'{LAB}/nas'); open(f'{LAB}/nas/index.html', 'w').write('nas thuis\n'); www = f'{LAB}/www'; os.makedirs(www); open(www + '/index.html', 'w').write('hallo uit de namespace\n'); open(www + '/big', 'wb').write(os.urandom(30_000_000))
    web = lambda addr, port: subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-inet', sys.executable, '-m', 'http.server', str(port), '--bind', addr, '-d', www], stdout=open(f'{LAB}/web-{addr}.log', 'w'), stderr=subprocess.STDOUT)
    procs['web'], procs['web2'] = web('45.45.45.45', 80), web('127.0.0.1', 8080)
    procs['dns'] = subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-inet', sys.executable, '-c', '''
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("45.45.45.45", 53))
while True:
    q, a = s.recvfrom(1500); end = q.index(b"\\0", 12) + 5; t = q[end - 4:end - 2]
    ans = b"\\xc0\\x0c\\0\\1\\0\\1\\0\\0\\0\\x3c\\0\\4" + bytes([45, 45, 45, 45]) if t == b"\\0\\1" else b""
    print(a[0], q[12:end - 5], flush=True); s.sendto(q[:2] + b"\\x81\\x80\\0\\1" + struct.pack(">H", bool(ans)) + b"\\0\\0\\0\\0" + q[12:end] + ans, a)
'''], stdout=open(f'{LAB}/dns.log', 'w'))
    node('inet', 'seed', 'seed', 'listen.bind=10.50.0.1', 'control.listen=127.0.0.1:17600')
    m = wait('seed started', lambda: re.search(r'<ip>:(\d+)(#\w+)', open(f'{LAB}/seed.log').read()))
    seed = f'network.seeds=10.50.0.1:{m[1]}{m[2]}'
    for i in range(5): node('inet', f'relay{i}', 'run', seed, 'listen.bind=10.50.0.1', f'control.listen=127.0.0.1:{17601 + i}')
    node('inet', 'exit', 'run', seed, 'listen.bind=10.50.0.1', 'control.listen=127.0.0.1:17610', 'exit.enabled=true')
    node('inet', 'server', 'run', seed, 'listen.bind=10.50.0.1', 'control.listen=127.0.0.1:17611', 'node.hostname=marty')
    node('lan', 'home', 'run', seed)
    node('cli', 'client', 'run', seed, 'participate.enabled=false', 'socks.enabled=true', 'vpn.adapter=interface', 'vpn.dns_upstream=45.45.45.45:53')
    wait('client connected', lambda: status('cli', 'client')['ready'])
    wait('name registered', lambda: status('inet', 'server')['name']['status'] == 'active')
    in_ns('inet', 'server', 'service', 'add', 'web', '80', '127.0.0.1:8080')

    print('--- split mode: only .dwaalspoor')
    check('DNS gives an overlay address', (o := sh('cli', 'getent ahosts marty.dwaalspoor')).startswith(('fd5a:', '198.19.')), o.split('\n')[0])
    check('ordinary program opens http://marty.dwaalspoor', 'hallo' in sh('cli', 'curl -sS -m 20 http://marty.dwaalspoor/'))
    check('alias marty.net.dwaalspoor', 'hallo' in sh('cli', 'curl -sS -m 20 http://marty.net.dwaalspoor/'))
    check('unknown name gives an error', 'hallo' not in (o := sh('cli', 'curl -sS -m 30 http://bestaatniet.dwaalspoor/; curl -sS -m 30 --socks5-hostname 127.0.0.1:7650 http://bestaatniet.dwaalspoor/')), o.split('\n')[-1])
    check('and breaks nothing', all('hallo' in sh('cli', f'curl -sS -m 20 {x} http://marty.dwaalspoor/') for x in ['', '--socks5-hostname 127.0.0.1:7650']))
    check('subdomain blog.marty.dwaalspoor', 'hallo' in sh('cli', 'curl -sS -m 20 http://blog.marty.dwaalspoor/'))
    check('clearnet goes direct', 'hallo' in sh('cli', 'curl -sS -m 5 http://45.45.45.45/') and '10.99.1.2' in open(f'{LAB}/web-45.45.45.45.log').read())
    o = sh('cli', 'curl -sS -m 60 -o /dev/null -w "%{size_download} %{speed_download}" http://marty.dwaalspoor/big', 70).split()
    check('download of 30 MB through the interface', o[0] == '30000000', f'{float(o[-1]) * 8 / 1e6:.0f} Mbit/s' if len(o) == 2 else ' '.join(o))
    print('--- behind NAT, without port mapping')
    wait('home router uses introducers', lambda: status('lan', 'home')['reachable'] == 'introducers', 90)
    # Tunnels live for ten minutes, so most are from before this router was known. A restart makes new ones.
    for i in range(5): in_ns('inet', f'relay{i}', 'restart')
    wait('others build tunnels through it', lambda: status('lan', 'home')['relayed_tunnels'] > 0, 60)
    # A visitor that does not relay is unknown to it, so only a hole lets it in.
    if len(sys.argv) > 2:
        o = sh('inet', f"PUNCH_SEED='10.50.0.1:{m[1]}{m[2]}' PUNCH_HOME={status('lan', 'home')['router']} {os.path.abspath(sys.argv[2])} -test.run TestPunch -test.v", 90)
        check('UDP hole punching with an introducer', '--- PASS' in o, next((l for l in o.split('\n') if 'through the hole' in l or 'no hole' in l), o[-200:]))
        # Control: the same address without introducer stays closed.
        c = sh('inet', "python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'x'*1200,('10.99.2.2',%d)); print(s.recv(10))\"" % status('lan', 'home')['udp_port'])
        check('without introducer the router stays closed', 'timed out' in c or 'refused' in c, c.split('\n')[-1])

    # The guide for forwarding by hand: closed, then open after doing what it says.
    in_ns('lan', 'home', 'config', 'set', 'listen.upnp', 'false')
    before = json.loads(in_ns('lan', 'home', '--json', 'port'))
    check('port guide: closed before forwarding', 'is closed' in in_ns('lan', 'home', 'port', '--check') and status('lan', 'home')['light'] == 'orange', f"udp {before['port']} to {before['local_ip']}")
    fw = f"udp dport {before['port']}"
    sh('nat', f'nft add chain ip n d "{{ type nat hook prerouting priority -100; }}"; nft add rule ip n d iifname wan {fw} dnat to {before["local_ip"]}:{before["port"]}; nft add rule ip n f iifname wan {fw} accept')
    time.sleep(5.5)
    o = in_ns('lan', 'home', 'port', '--check')
    check('port guide: open after forwarding', 'is open' in o, o)
    wait('traffic light turns green', lambda: status('lan', 'home')['light'] == 'green', 30)

    print('--- full mode: everything through an exit')
    procs['client'].send_signal(signal.SIGTERM); procs['client'].wait(15)
    check('resolv.conf restored after stop', open(f'{LAB}/cli-resolv.conf').read() == 'nameserver 10.99.1.1\n')
    check('interface removed after stop', 'dwaal0' not in sh('cli', 'cat /proc/net/dev'))
    cli('client', 'config', 'set', 'vpn.mode', 'full'); start('cli', 'client')
    wait('client connected again', lambda: status('cli', 'client')['ready'])
    open(f'{LAB}/web-45.45.45.45.log', 'w').close()
    r = wait('clearnet through the exit', lambda: 'hallo' in sh('cli', 'curl -sS -m 10 http://45.45.45.45/'))
    log = open(f'{LAB}/web-45.45.45.45.log').read().strip('\0')
    check('web server does not see the client', '10.99.1.2' not in log and 'GET /' in log, log.split(' ')[0])
    open(f'{LAB}/dns.log', 'w').close()
    check('clearnet DNS name through the exit', 'hallo' in sh('cli', 'curl -4 -sS -m 25 http://voorbeeld.test/'))
    d = open(f'{LAB}/dns.log').read().strip('\0')
    check('DNS server does not see the client', d and '10.99.1.2' not in d, d.split('\n')[0])
    check('.dwaalspoor still works', 'hallo' in sh('cli', 'curl -sS -m 25 http://marty.dwaalspoor/'))
    o = sh('cli', 'curl -sS -m 90 -o /dev/null -w "%{size_download} %{speed_download}" http://45.45.45.45/big', 95).split()
    check('30 MB from the clearnet', o[0] == '30000000', f'{float(o[-1]) * 8 / 1e6:.0f} Mbit/s' if len(o) == 2 else ' '.join(o))

    # A restart, while a program keeps sending: not one packet may go around the tunnel.
    procs['udp'] = subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-inet', sys.executable, '-c', """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('45.45.45.45', 9999)); seen = set()
while True:
    a = s.recvfrom(100)[1][0]
    if a not in seen: seen.add(a); print(a, flush=True)
"""], stdout=open(f'{LAB}/udp.log', 'w'))
    sender = subprocess.Popen(['nsenter', '--net=/var/run/netns/dw-cli', sys.executable, '-c', """
import socket, time
end, sent, stopped = time.time() + 14, 0, 0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # not connected: every packet looks up its route again
while time.time() < end:
    try: s.sendto(b'x', ('45.45.45.45', 9999)); sent += 1
    except OSError: stopped += 1
    time.sleep(.0005)
print(sent, stopped)
"""], stdout=subprocess.PIPE)
    time.sleep(2); in_ns('cli', 'client', 'restart')
    sent, stopped = map(int, sender.communicate()[0].split())
    seen = open(f'{LAB}/udp.log').read().split()
    check('kill switch holds during a restart', '10.99.1.2' not in seen and stopped > 0 and sent > 100, f'{sent} sent, {stopped} stopped, seen from {seen}')
    wait('client back after the restart', lambda: status('cli', 'client')['ready'] and 'hallo' in sh('cli', 'curl -sS -m 10 http://45.45.45.45/'))
    cli('client', 'config', 'set', 'vpn.mode', 'split'); in_ns('cli', 'client', 'restart'); time.sleep(3)
    wait('client back in split mode', lambda: status('cli', 'client')['ready'])
    check('no kill switch left in split mode', 'hallo' in sh('cli', 'curl -sS -m 5 http://45.45.45.45/') and 'hallo' in sh('cli', 'curl -sS -m 20 http://marty.dwaalspoor/'))
    cli('client', 'config', 'set', 'vpn.mode', 'full'); in_ns('cli', 'client', 'restart'); time.sleep(3)
    wait('client back in full mode', lambda: status('cli', 'client')['ready'])
    own_nodes(seed)
    open(f'{LAB}/web-45.45.45.45.log', 'w').close()
    o = sh('cli', 'curl -sS -m 5 http://45.45.45.45/')
    check('kill switch holds after a crash', 'hallo' not in o and 'GET' not in open(f'{LAB}/web-45.45.45.45.log').read(), o[:60])
    sh('cli', f'{BIN} --dir {LAB}/client cleanup')
    check('cleanup restores the connection', 'hallo' in sh('cli', 'curl -sS -m 5 http://45.45.45.45/'))
    check('cleanup restores resolv.conf', open(f'{LAB}/cli-resolv.conf').read() == 'nameserver 10.99.1.1\n')
    networks()

try:
    main()
finally:
    for p in procs.values(): p.kill()
    for n in NS:
        try: netns.remove('dw-' + n)
        except OSError: pass
print('\nfailed: ' + ', '.join(failed) if failed else '\nall checks passed'); sys.exit(bool(failed))
