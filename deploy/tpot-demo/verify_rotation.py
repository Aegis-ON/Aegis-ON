"""Exercise this dedicated demo VM with real loopback/bridge HTTP requests and T-Pot logrotate."""
from collections import Counter
from http.cookiejar import CookieJar
import gzip
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from urllib.request import Request, HTTPCookieProcessor, ProxyHandler, build_opener
from uuid import uuid4

APP = Path('/home/ubuntu/aegis-demo/app')
STATE = APP.parent / 'state'
sys.path[:0] = [str(APP/'src'), str(APP/'scripts')]
from aegis_on.deception import normalize_deception
from collect_sensor_log import conpot_event, eve_alert
from follow_sensor_log import rotations

SENSORS = {
    'tpot-conpot': (conpot_event, Path('/opt/aegis-tpot/data/conpot/log/conpot_default.json')),
    'tpot-suricata': (eve_alert, Path('/opt/aegis-tpot/data/suricata/log/eve.json')),
}
UNITS = ['aegis-follow@conpot', 'aegis-follow@suricata']
API = 'http://127.0.0.1:8766'
client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))


def cmd(*args):
    return subprocess.check_output(args, text=True).strip()


def originals():
    keys = {}
    for collector, (convert, logfile) in SENSORS.items():
        group = set()
        for path in rotations(logfile):
            if not path.exists():
                continue
            opener = gzip.open if path.suffix == '.gz' else open
            with opener(path, 'rb') as stream:
                for line in stream:
                    if not line.endswith(b'\n') or not line.strip():
                        continue
                    event = convert(json.loads(line), collector)
                    if event:
                        _, entries = normalize_deception({'events':[event]}, collector)
                        group.add(entries[0]['event_key'])
        keys[collector] = group
    return keys


def db_ids():
    with sqlite3.connect((STATE/'history.sqlite3').as_uri()+'?mode=ro', uri=True) as db:
        return dict(db.execute('SELECT event_key,event_id FROM stream_events'))


def history():
    with client.open(API+'/api/v1/history', timeout=8) as r:
        return json.load(r)


def wait_for(check, label):
    for _ in range(65):
        if check():
            return
        time.sleep(1)
    raise RuntimeError('Timed out: '+label)


def audit(expect_keys):
    missing = set.union(*expect_keys.values()) - db_ids().keys()
    if missing:
        return False
    state = history()
    observed = Counter(e['event_id'] for a in state['analyses'] for e in a.get('source_events', []))
    linked = Counter(e for d in state['detections'] for e in d['event_ids'])
    ids = db_ids()
    return all(observed[ids[k]] == linked[ids[k]] == 1 for keys in expect_keys.values() for k in keys)


def validate():
    user, password = (STATE/'local-login.txt').read_text().splitlines()
    req = Request(API+'/api/v1/login', data=json.dumps({'username':user,'password':password}).encode(),
                  headers={'Content-Type':'application/json'})
    client.open(req).close()
    names = []
    before = originals()
    marker = uuid4().hex[:10]
    image = cmd('docker','inspect','--format','{{.Image}}','conpot')
    # Conpot groups requests from the same client IP into one session. Keep
    # temporary clients alive for the duration of the check, choosing a source
    # IP that hasn't appeared in the retained sessions of previous checks.
    known_ips = set()
    for path in rotations(SENSORS['tpot-conpot'][1]):
        if path.exists():
            with (gzip.open if path.suffix == '.gz' else open)(path, 'rb') as records:
                known_ips.update(json.loads(line)['src_ip'] for line in records if line.endswith(b'\n') and line.strip())

    def request():
        for _ in range(64):
            name = 'aegis-check-'+marker+'-'+str(len(names))
            cmd('docker','run','-d','--name',name,'--network','aegis-tpot_default',
                '--entrypoint','sleep',image,'300')
            names.append(name)
            address = cmd('docker','inspect','--format',
                          '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',name)
            if address not in known_ips:
                known_ips.add(address)
                break
        else:
            raise RuntimeError('No fresh test client IP within the demo limit')
        code = """import http.client
c=http.client.HTTPConnection('conpot',80,timeout=5)
c.request('GET','/',headers={'User-Agent':'pensar-apex','Connection':'close'})
r=c.getresponse(); r.read(); assert 200 <= r.status < 400"""
        cmd('docker','exec',name,'python3','-c',code)
    try:
        request()
        wait_for(lambda: all(originals()[k] - before[k] for k in before), 'initial sensor records')
        baseline = originals()
        wait_for(lambda:audit(baseline), 'initial live ingestion')
        cmd('systemctl','stop',*UNITS)
        request()
        wait_for(lambda: all(originals()[k] - baseline[k] for k in baseline), 'unread source events')
        asleep = originals()
        archived_keys = set.union(*(asleep[k]-baseline[k] for k in baseline))
        assert archived_keys.isdisjoint(db_ids()), 'collectors continued writing while stopped'
        # Use the first rotation stanza shipped in this tpotinit image, restricted
        # to these two demo files. Do not rotate unrelated services or data.
        rotate = """set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
printf '%s\\n' /data/conpot/log/conpot_default.json /data/suricata/log/eve.json > "$dir/conf"
sed -n '/^{/{:body;p;n;/^}/!b body;p;q;}' /opt/tpot/etc/logrotate/logrotate.conf >> "$dir/conf"
/usr/sbin/logrotate -f -s "$dir/state" "$dir/conf"
test -s /data/conpot/log/conpot_default.json.1.gz
test -s /data/suricata/log/eve.json.1.gz"""
        cmd('docker','exec','tpotinit','sh','-ec',rotate)
        request()
        wait_for(lambda: all(originals()[k]-asleep[k] for k in asleep),'new active file records')
        expected = originals()
        for k in expected:
            assert asleep[k] <= expected[k], 'original data missing after rotation'
        cmd('systemctl','start',*UNITS)
        wait_for(lambda:audit(expected), 'backfill from .gz and active file')
        cmd('systemctl','restart',*UNITS)
        request()
        wait_for(lambda:all(originals()[k]-expected[k] for k in expected), 'post-restart records')
        final = originals()
        wait_for(lambda:audit(final), 'post-restart ingestion')
        print(json.dumps({'new_source_events':{k:len(final[k]-before[k]) for k in final},
                          'recovered_from_archives':len(archived_keys),'missing':0,'duplicate':0}))
    finally:
        cmd('systemctl','start',*UNITS)
        if names:
            subprocess.run(['docker','rm','-f',*names],stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    validate()
