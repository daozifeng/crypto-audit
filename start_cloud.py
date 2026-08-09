import sys, os
sys.path.insert(0, '/root')
from crypto_audit_server import Handler, HTTPServer
import socket
s = socket.socket()
s.bind(('0.0.0.0', 0))
port = s.getsockname()[1]
s.close()
print(f'PORT:{port}')
HTTPServer(('0.0.0.0', 6006), Handler).serve_forever()
