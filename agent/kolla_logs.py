"""Local/SSH execution of the fixed read-only Kolla log sampler."""
import datetime as dt
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

from kolla_log_probe import SERVICES

HOST_PATTERN = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$')
TERM_PATTERN = re.compile(r'^[a-zA-Z0-9_.:-]{4,100}$')

class KollaLogCollector:
    def __init__(self, hosts, sudo=False, since=None, until=None, lookback_hours=2, timeout=35, max_bytes=32*1024*1024):
        if not hosts or len(hosts)>12 or any(not HOST_PATTERN.fullmatch(h) for h in hosts):
            raise ValueError('Log hosts must be 1..12 trusted hostnames (letters, numbers, dot, underscore, hyphen)')
        if not (1<=lookback_hours<=720):
            raise ValueError('Log lookback must be 1..720 hours')
        if timeout<5 or timeout>120:
            raise ValueError('Log timeout must be 5..120 seconds')
        self.hosts = list(dict.fromkeys(hosts))
        self.sudo = sudo
        self.timeout = timeout
        self.max_bytes = max_bytes
        end = dt.datetime.now(dt.timezone.utc)
        self.since = since or (end-dt.timedelta(hours=lookback_hours)).isoformat()
        self.until = until or end.isoformat()
        def aware(value):
            v=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
            return v.replace(tzinfo=dt.timezone.utc) if v.tzinfo is None else v
        if aware(self.since)>aware(self.until):
            raise ValueError('--log-since must be earlier than --log-until')
        self.script = Path(__file__).with_name('kolla_log_probe.py').read_text()
        self.terms = []
        self.auto_window = False
    def anchor(self, timestamp):
        point=dt.datetime.fromisoformat(timestamp.replace('Z','+00:00'))
        if point.tzinfo is None:
            point=point.replace(tzinfo=dt.timezone.utc)
        point=point.astimezone(dt.timezone.utc)
        self.since=(point-dt.timedelta(minutes=10)).isoformat()
        self.until=(point+dt.timedelta(minutes=10)).isoformat()
    def set_terms(self, terms):
        self.terms = list(dict.fromkeys(t for t in terms if TERM_PATTERN.fullmatch(t)))[:8]
    def search(self, service):
        if service not in SERVICES:
            raise ValueError('Service not allowed')
        started=time.monotonic()
        results=[]
        for host in self.hosts:
            args=[service,self.since,self.until,json.dumps(self.terms),'8',str(self.max_bytes)]
            inner=['python3','-c',self.script,*args]
            if self.sudo:
                inner=['sudo','-n',*inner]
            is_local=host in ('localhost','127.0.0.1',socket.gethostname(),socket.getfqdn())
            if is_local:
                cmd=inner
            else:
                # SSH joins arguments into a remote shell command. Quote each fixed/validated argument.
                remote=' '.join(shlex.quote(a) for a in inner)
                cmd=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5','-o','StrictHostKeyChecking=yes',host,remote]
            try:
                result=subprocess.run(cmd,shell=False,capture_output=True,text=True,timeout=self.timeout,check=False)
                if result.returncode:
                    results.append({'host':host,'status':'permission_denied' if result.returncode==1 and self.sudo else 'read_error', 'returncode':result.returncode})
                    continue
                data=json.loads(result.stdout)
                if 'error' in data:
                    results.append({'host':host,'status':'read_error','reason':data['error']})
                else:
                    data['host']=host
                    data['status'] = (
                        'ok' if data['matched'] or data['generic'] else
                        'permission_denied' if data['permission_denied'] else
                        'read_error' if data.get('directory_access') == 'read_error' else
                        'not_present' if not data['files_found'] else
                        'outside_sampled_window' if data.get('requested_window_predates_sampled_logs') else
                        'no_match'
                    )
                    results.append(data)
            except subprocess.TimeoutExpired:
                results.append({'host':host,'status':'timeout'})
            except (OSError,ValueError,UnicodeError):
                results.append({'host':host,'status':'execution_error'})
        return {'service':service,'window':{'since':self.since,'until':self.until},
                'terms':self.terms,'host_results':results,
                'seconds':round(time.monotonic()-started,3)}
