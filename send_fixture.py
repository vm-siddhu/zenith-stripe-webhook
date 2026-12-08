"""Local signed event sender; independent of the webhook implementation."""
import argparse, hashlib, hmac, os, time, urllib.request, urllib.error
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('fixture',type=Path)
p.add_argument('--mode',choices=['valid','invalid','stale','missing'],default='valid')
p.add_argument('--url',default='http://127.0.0.1:8000/webhook')
a=p.parse_args()
secret=os.environ['STRIPE_WEBHOOK_SECRET'].encode()
raw=a.fixture.read_bytes()
t=int(time.time())-(600 if a.mode=='stale' else 0)
mac=hmac.new(secret,str(t).encode()+b'.'+raw,hashlib.sha256).hexdigest()
if a.mode=='invalid': mac='0'*64
headers={'Content-Type':'application/json'}
if a.mode!='missing': headers['Stripe-Signature']=f't={t},v1={mac}'
req=urllib.request.Request(a.url,data=raw,headers=headers,method='POST')
try:
    with urllib.request.urlopen(req,timeout=5) as r: print(r.status,r.read().decode())
except urllib.error.HTTPError as e: print(e.code,e.read().decode())
