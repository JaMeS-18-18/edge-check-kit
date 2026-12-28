#!/usr/bin/env python3
# Origin candidate scanner: per IP, TLS:443 (SNI api.drxpay.pro, Hosts api.drxpay.pro + drxpay.pro)
# and plain HTTP:80 (same Hosts). Hit = cert DER or response body mentions drxpay/brand.
import asyncio, ssl, sys, json, re, time

IPFILE = sys.argv[1]; OUTFILE = sys.argv[2]
CONC = int(sys.argv[3]) if len(sys.argv) > 3 else 400
TO = float(sys.argv[4]) if len(sys.argv) > 4 else 3.0
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
SEM = asyncio.Semaphore(CONC)
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE

REQ = (f"GET / HTTP/1.1\r\nHost: api.drxpay.pro\r\nUser-Agent: {UA}\r\nAccept: */*\r\n"
       f"Accept-Language: en-US,en;q=0.9\r\nConnection: keep-alive\r\n\r\n"
       f"GET / HTTP/1.1\r\nHost: drxpay.pro\r\nUser-Agent: {UA}\r\nAccept: text/html,application/xhtml+xml\r\n"
       f"Accept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n").encode()

def summarize(txt):
    head, _, body = txt.partition('\r\n\r\n')
    low = (head + '\n' + body).lower()
    hdr = ' | '.join([l.strip() for l in head.split('\r\n')[:24] if any(k in l.lower() for k in
          ('server:', 'x-powered-by', 'location:', 'content-type:', 'x-nextjs', 'x-clerk', 'cf-ray', 'via:', 'x-middleware'))])[:300]
    return {
        'status': head.split('\r\n', 1)[0][:70],
        'hdr': hdr,
        'body_hit': ('drxpay' in body.lower()) or bool(re.search(r'Dr\s?X\s?Pay', body)) or ('drxpay api is running' in body.lower()),
        'api_running': 'drxpay api is running' in low,
        'express': 'x-powered-by: express' in low,
        'nextjs': 'x-powered-by: next.js' in low,
        'snippet': (head[:200] + ' || ' + body[:260].replace('\r\n', ' ').replace('\n', ' '))[:500]
    }

async def read_resp(rd, w, tls):
    data = b''
    while len(data) < 5000:
        try:
            ch = await asyncio.wait_for(rd.read(2500), timeout=max(1.0, TO / 2))
        except Exception:
            break
        if not ch:
            break
        data += ch
    txt = data.decode('latin1', 'ignore')
    parts = re.split(r'(?=HTTP/1\.[01] \d{3})', txt)
    parts = [p for p in parts if p.strip()]
    return [summarize(p) for p in parts[:2]]

async def probe(ip):
    async with SEM:
        r = {'ip': ip}
        # 443 TLS
        try:
            rd, w = await asyncio.wait_for(asyncio.open_connection(ip, 443, ssl=CTX, server_hostname='api.drxpay.pro'), timeout=TO)
            so = w.get_extra_info('ssl_object')
            der = so.getpeercert(binary_form=True) if so else b''
            cert_hit = b'drxpay' in (der or b'').lower()
            w.write(REQ); await w.drain()
            resps = await read_resp(rd, w, True)
            try: w.close()
            except Exception: pass
            r['tls'] = {'cert_drxpay': cert_hit, 'resps': resps}
        except Exception as e:
            r['tls_err'] = type(e).__name__
        # 80 HTTP
        try:
            rd, w = await asyncio.wait_for(asyncio.open_connection(ip, 80), timeout=TO)
            w.write(REQ); await w.drain()
            resps = await read_resp(rd, w, False)
            try: w.close()
            except Exception: pass
            r['http'] = {'resps': resps}
        except Exception as e:
            r['http_err'] = type(e).__name__
        hit = False
        t = r.get('tls') or {}
        if t.get('cert_drxpay'): hit = True
        for resp in (t.get('resps') or []) + ((r.get('http') or {}).get('resps') or []):
            if resp.get('body_hit') or resp.get('api_running'): hit = True
        return r if hit else None

async def main():
    ips = [l.strip() for l in open(IPFILE) if l.strip()]
    out = open(OUTFILE, 'a')
    t0 = time.time(); done = 0; hits = 0
    it = iter(ips)
    tasks = set()
    ex = asyncio.get_event_loop()
    async def worker():
        nonlocal done, hits
        while True:
            try: ip = next(it)
            except StopIteration: return
            res = await probe(ip)
            done += 1
            if res:
                hits += 1
                out.write(json.dumps(res) + '\n'); out.flush()
            if done % 500 == 0:
                print(f"P {done}/{len(ips)} {time.time()-t0:.0f}s hits={hits}", flush=True)
    await asyncio.gather(*[worker() for _ in range(min(CONC, len(ips) or 1))])
    print(f"DONE n={len(ips)} hits={hits} {time.time()-t0:.0f}s", flush=True)

asyncio.run(main())
