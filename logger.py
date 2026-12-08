import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
LOCK = Lock()
LOG = Path(__file__).with_name('received.jsonl')
FIELDS = {'event_id','session_id','amount_total','currency','payment_status','customer_email','plan'}
class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == '/health': self.reply(200, {'status':'ok'})
        else: self.reply(404, {'error':'not found'})
    def do_POST(self):
        if self.path != '/internal/payment-log': return self.reply(404, {'error':'not found'})
        try:
            n = int(self.headers.get('Content-Length','0'))
            if not 0 < n <= 65536: raise ValueError()
            data = json.loads(self.rfile.read(n))
            if not isinstance(data,dict) or set(data)!=FIELDS: raise ValueError()
            if type(data['amount_total']) is not int or data['amount_total'] < 0: raise ValueError()
            if any(not isinstance(data[k],str) or not data[k] for k in FIELDS-{'amount_total'}): raise ValueError()
            if data['payment_status']!='paid' or len(data['currency'])!=3 or data['currency']!=data['currency'].lower(): raise ValueError()
        except (ValueError,TypeError,UnicodeError): return self.reply(400, {'error':'invalid payload'})
        with LOCK:
            with LOG.open('a',encoding='utf-8') as out: out.write(json.dumps(data)+'\n')
        self.reply(200, {'accepted':True,'event_id':data['event_id']})
if __name__=='__main__':
    ThreadingHTTPServer(('127.0.0.1',int(os.getenv('LOGGER_PORT','8001'))),Handler).serve_forever()
