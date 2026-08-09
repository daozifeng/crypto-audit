"""
密码学安全审计产品 — 生产环境启动脚本
使用 Waitress WSGI 服务器，多线程，支持外网访问
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))

from waitress import serve
from crypto_audit_server import Handler, HTTPServer
import socket

class WSGIApp:
    """将 BaseHTTPRequestHandler 包装为 WSGI 兼容"""
    def __init__(self, handler_class):
        self.handler_class = handler_class
    
    def __call__(self, environ, start_response):
        from io import BytesIO
        
        # 构建请求
        path = environ.get('PATH_INFO', '/')
        qs = environ.get('QUERY_STRING', '')
        if qs:
            path += '?' + qs
        
        method = environ.get('REQUEST_METHOD', 'GET')
        content_length = int(environ.get('CONTENT_LENGTH', 0))
        body = environ['wsgi.input'].read(content_length) if content_length > 0 else b''
        
        # 创建handler实例处理请求
        handler = self.handler_class(
            requestline=f"{method} {path} HTTP/1.1",
            client_address=('127.0.0.1', 0),
            server=None
        )
        
        # 注入请求数据
        handler.rfile = BytesIO(body)
        handler.wfile = BytesIO()
        handler.headers = {}
        for key, value in environ.items():
            if key.startswith('HTTP_'):
                handler.headers[key[5:].replace('_', '-').title()] = value
        handler.headers['Content-Length'] = str(content_length)
        
        # 处理请求
        if method == 'GET':
            handler.do_GET()
        elif method == 'POST':
            handler.do_POST()
        else:
            handler.send_response(405)
            handler.end_headers()
        
        # 读取响应
        handler.wfile.seek(0)
        response_data = handler.wfile.read()
        
        status = f"{handler._response_code or 200} OK"
        headers = [('Content-Type', 'text/html; charset=utf-8'),
                   ('Access-Control-Allow-Origin', '*')]
        
        start_response(status, headers)
        return [response_data]

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8930))
    host = os.environ.get('HOST', '0.0.0.0')
    
    print(f"""
╔══════════════════════════════════════════════╗
║   Crypto Audit Server — Production Mode     ║
║   Waitress WSGI | Multi-threaded            ║
║   http://{host}:{port}                  ║
╚══════════════════════════════════════════════╝
    """, flush=True)
    
    # Waitress 不支持 WSGI 包装的 BaseHTTPRequestHandler 直接使用
    # 改用原生的 ThreadingHTTPServer
    from http.server import ThreadingHTTPServer
    
    server = ThreadingHTTPServer((host, port), Handler)
    print(f'[Server] Listening on {host}:{port}', flush=True)
    print(f'[Server] Press Ctrl+C to stop', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n[Server] Shutting down...', flush=True)
        server.shutdown()
