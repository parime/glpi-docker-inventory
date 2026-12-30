"""Faux Proxmox VE (API en lecture seule) pour les tests manuels (données fictives).

Répond aux seules requêtes GET que le plugin envoie, sous /api2/json, à partir de fixture.json relu à
chaque requête : une clé par chemin, réponse sous « data », comme le décrit la documentation officielle
(https://pve.proxmox.com/pve-docs/api-viewer/). Toute autre méthode est refusée (405).

Jeton exigé si MOCK_TOKEN est défini (« glpi@pve!inventaire=<secret> »), jamais écrit dans le journal.
Supposition non documentée : un conteneur supprimé répond 500 à /status/current.

Usage : [MOCK_TOKEN=...] python server.py fixture.json [port] [certificat.pem clé.pem]
"""
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

FIXTURE = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8006
TOKEN = os.environ.get('MOCK_TOKEN', '')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse_write(self):
        self.reply(405, {'data': None})

    do_POST = do_PUT = do_DELETE = do_PATCH = refuse_write

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        print(f'GET {path}', flush=True)
        if TOKEN and self.headers.get('Authorization') != 'PVEAPIToken=' + TOKEN:
            return self.reply(401, {'data': None})
        if not path.startswith('/api2/json/'):
            return self.reply(404, {'data': None})
        with open(FIXTURE, encoding='utf-8') as handle:
            data = json.load(handle)
        path = path[len('/api2/json'):]
        if path in data:
            return self.reply(200, {'data': data[path]})
        return self.reply(500 if path.endswith('/status/current') else 404, {'data': None})


if __name__ == '__main__':
    server = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    if len(sys.argv) > 4:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # TLS 1.2 au moins, comme un vrai serveur Proxmox VE (CodeQL py/insecure-protocol).
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(sys.argv[3], sys.argv[4])
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
