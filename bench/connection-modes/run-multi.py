#!/usr/bin/env python3
"""Two interleaved generators, one local noop server; no system limits changed."""
import argparse, csv, pathlib, select, shutil, subprocess, time
ap=argparse.ArgumentParser()
ap.add_argument('--clients',type=int,default=100000)
ap.add_argument('--period',type=int,default=30)
ap.add_argument('--rounds',type=int,default=6)
ap.add_argument('--prefix',default='/private/tmp/lookup-100k-split')
a=ap.parse_args()
assert a.clients % 2 == 0
binary=str(pathlib.Path(__file__).resolve().parent / 'target/release/lookup-connection-modes')
processes=[]
files=[]

def output(s): print(s,flush=True)
def sample(server):
    server.stdin.write('sample\n'); server.stdin.flush()
    if not select.select([server.stdout],[],[],30)[0]: raise RuntimeError('server sample timeout')
    fields=list(map(int,server.stdout.readline().split()))
    if len(fields)!=4: raise RuntimeError('invalid server sample')
    return fields

def health():
    pressure=int(subprocess.check_output(['sysctl','-n','kern.memorystatus_vm_pressure_level'],text=True))
    free=shutil.disk_usage('/private/tmp').free
    if pressure>=4: raise RuntimeError('stopped: critical machine memory pressure')
    if free < 100*1024*1024: raise RuntimeError('stopped: less than 100 MiB disk space free')
    pids=','.join(str(p.pid) for p in processes if p.poll() is None)
    usage=subprocess.run(['ps','-o','pid=,rss=,%cpu=','-p',pids],capture_output=True,text=True).stdout.strip()
    output(f'health pressure={pressure} free_disk_mib={free//1048576} processes=[{usage.replace(chr(10), "; ")}]')

try:
    serverlog=open(a.prefix+'-server.log','w');files.append(serverlog)
    server=subprocess.Popen([binary,'--server','--mode','zero-rtt','--clients',str(a.clients),'--worker-threads','4','--server-sessions',str(max(a.clients*4,4096))],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=serverlog,text=True,bufsize=1)
    processes.append(server)
    if not select.select([server.stdout],[],[],30)[0]: raise RuntimeError('server readiness timeout')
    addr=server.stdout.readline().strip()
    if len(addr.split())!=3: raise RuntimeError('server failed to start')
    output(f'server pid={server.pid} addr={addr}')
    clients=[]
    for i,base in enumerate([5000,31000]):
        log=pathlib.Path(a.prefix+f'-client{i}.log')
        err=open(log,'w');out=open(a.prefix+f'-client{i}.csv','w');files.extend([err,out])
        cmd=[binary,'--mode','zero-rtt','--clients',str(a.clients//2),'--rounds',str(a.rounds),'--period-secs',str(a.period),'--concurrency','1024','--worker-threads','3','--client-port-base',str(base),'--server-sessions',str(max(a.clients*4,4096)),'--ticket-grace-ms','200','--settle-secs','0','--remote-server',addr,'--start-gate','--phase-offset-us',str(i*a.period*1000000//a.clients),'--hard-exit']
        client=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=out,stderr=err,text=True)
        clients.append((client,log));processes.append(client)
        output(f'client{i} pid={client.pid}')
    deadline=time.monotonic()+900
    last_health=0
    while not all('READY clients=' in log.read_text() for _,log in clients):
        for client,log in clients:
            if client.poll() is not None: raise RuntimeError(f'client setup failed: {log.read_text()[-2000:]}')
        if time.monotonic()>deadline: raise RuntimeError('setup timeout')
        if time.monotonic()-last_health>=15:
            health();last_health=time.monotonic()
            for i,(_,log) in enumerate(clients): output(f'client{i}: {log.read_text().splitlines()[-1]}')
        time.sleep(2)
    output('all clients ready')
    statsfile=open(a.prefix+'-server.csv','w');files.append(statsfile)
    writer=csv.writer(statsfile);writer.writerow(['stage','elapsed_s','rss_kib','cpu_ms','heap_live_bytes','heap_reserved_bytes'])
    writer.writerow(['baseline',0,*sample(server)]);statsfile.flush()
    epoch_ms=int(time.time()*1000)+5000
    start=time.monotonic()+5
    for client,_ in clients:
        client.stdin.write(str(epoch_ms)+'\n');client.stdin.flush()
    output(f'start_unix_ms={epoch_ms}')
    next_sample=start+a.period+1
    round=0
    while any(p.poll() is None for p,_ in clients):
        for p,log in clients:
            if p.poll() not in (None,0): raise RuntimeError(f'client failed: {log.read_text()[-2000:]}')
        now=time.monotonic()
        if now>=next_sample and round<a.rounds:
            stats=sample(server);elapsed=time.monotonic()-start
            writer.writerow([round,f'{elapsed:.3f}',*stats]);statsfile.flush()
            output(f'server round={round} elapsed={elapsed:.3f} stats={stats}')
            round+=1;next_sample=start+(round+1)*a.period+1
        if now-last_health>=15: health();last_health=now
        if now>start+a.period*a.rounds+120: raise RuntimeError('workload exceeded deadline by 120 seconds')
        time.sleep(1)
    for p,log in clients:
        if p.returncode!=0: raise RuntimeError(f'client failed: {log.read_text()[-2000:]}')
    # Include the final snapshot even when the last clients finish before its scheduled sample.
    if round<a.rounds:
        writer.writerow(['final',f'{time.monotonic()-start:.3f}',*sample(server)]);statsfile.flush()
    server.stdin.close()
    server.wait(timeout=30)
    if server.returncode: raise RuntimeError('server shutdown failed')
    output('SUCCESS: both generators completed')
finally:
    for p in reversed(processes):
        if p.poll() is None: p.terminate()
    for p in processes:
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.wait()
    for f in files:f.close()
