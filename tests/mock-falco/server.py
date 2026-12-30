"""Faux Falcosidekick-UI (API en lecture seule) pour les tests manuels et de bout en bout (données fictives).

Répond comme Falcosidekick-UI 2.3 aux seules requêtes que le plugin envoie, GET /api/v1/version et
GET /api/v1/events/search (paramètres since, priority, limit et page), d'après le projet :
https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/docs/swagger.yaml
https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/internal/models/models.go
https://github.com/falcosecurity/falcosidekick-ui/blob/v2.3.1/internal/database/redis/search.go
Toute autre méthode (POST...) est refusée (405) : le plugin ne doit jamais rien modifier.

Le fichier JSON est relu à chaque requête ; « ago » donne l'âge de l'alerte en secondes au démarrage du
serveur, son heure ne change donc pas d'une lecture à l'autre.

Authentification basique si MOCK_USER est défini. Le mot de passe n'est jamais écrit dans le journal.
Erreurs simulées (variable MOCK_SIMULATE, ou clé « simulate » du fichier) : 400, 401, 500, html, delay:<s>.

Usage : [MOCK_USER=... MOCK_PASSWORD=...] python server.py fixture.json [port]
"""
import base64
import json
import os
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

FIXTURE = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 2802
USER = os.environ.get('MOCK_USER', '')
PASSWORD = os.environ.get('MOCK_PASSWORD', '')
STARTED = time.time()


def expected_authorization():
    if USER:
        return 'Basic ' + base64.b64encode(f'{USER}:{PASSWORD}'.encode()).decode()
    return None


def search(events, query):
    """Tri par date décroissante et pagination, comme SearchKey() dans search.go."""
    since = int(query.get('since', ['0'])[0].rstrip('s') or 0)
    priorities = [p for p in query.get('priority', [''])[0].split(',') if p]
    limit = int(query.get('limit', ['0'])[0] or 0) or 100
    page = max(int(query.get('page', ['0'])[0] or 0) - 1, 0)
    found = []
    for event in events:
        when = STARTED - event['ago']
        if (since and when < time.time() - since) or (priorities and event['priority'] not in priorities):
            continue
        stamp = datetime.fromtimestamp(when, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f') + '123Z'
        found.append((when, {**{k: v for k, v in event.items() if k != 'ago'}, 'time': stamp}))
    found.sort(key=lambda item: -item[0])
    results = [event for _, event in found[page * limit:(page + 1) * limit]]
    statistics = {'returned': len(results), 'all': len(found)} if results else {'all': len(found)}
    return {'results': results, 'statistics': statistics}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, payload, content_type='application/json'):
        body = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse_write(self):
        print(f'{self.command} refused (read-only mock)', flush=True)
        self.reply(405, {'message': 'Method not allowed by the fake Falcosidekick-UI'})

    do_POST = do_PUT = do_PATCH = do_DELETE = refuse_write

    def do_GET(self):
        url = urlsplit(self.path)
        with open(FIXTURE, encoding='utf-8') as handle:
            data = json.load(handle)
        simulate = os.environ.get('MOCK_SIMULATE', '') or str(data.get('simulate') or '')
        expected = expected_authorization()
        authorized = expected is None or self.headers.get('Authorization') == expected
        print(f'GET auth_ok={authorized}', flush=True)
        if simulate.startswith('delay:'):
            time.sleep(float(simulate.split(':', 1)[1]))
        if simulate == '401' or not authorized:
            return self.reply(401, {'message': 'Unauthorized'})
        if simulate == '400':
            return self.reply(400, {'message': 'redis error (simulated)'})
        if simulate == '500':
            return self.reply(500, {'message': 'Internal Server Error'})
        if simulate == 'html':
            return self.reply(200, '<html></html>', 'text/html')
        if url.path == '/api/v1/version':
            return self.reply(200, data['version'])
        if url.path == '/api/v1/events/search':
            return self.reply(200, search(data['events'], parse_qs(url.query)))
        return self.reply(404, {'message': 'Not Found'})


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', PORT), Handler).serve_forever()
