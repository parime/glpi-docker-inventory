"""Faux serveur Portainer pour les tests manuels et de bout en bout (données fictives).

Répond comme l'API Portainer aux seules requêtes que le plugin envoie, à partir d'un fichier JSON
relu à chaque requête (on peut donc retirer un service pendant un test en modifiant le fichier).
Refuse toute requête sans l'en-tête X-API-Key attendu (401). N'écrit jamais la clé dans le
journal : seulement le chemin demandé et si la clé était valide.

Usage : MOCK_API_KEY=... [MOCK_STANDARD_KEY=...] python server.py fixture.json [port]
"""
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIXTURE = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9000
API_KEY = os.environ.get('MOCK_API_KEY', '')
STANDARD_KEY = os.environ.get('MOCK_STANDARD_KEY', '')
TOKENS = re.compile(r'^/api/users/(\d+)/tokens$')
STACK_FILE = re.compile(r'^/api/stacks/(\d+)/file$')
DOCKER = re.compile(r'^/api/endpoints/(\d+)/docker/(services|nodes|tasks|networks)$')
# Hôte Docker autonome : informations, conteneurs, images, détail d'un conteneur.
STANDALONE = re.compile(r'^/api/endpoints/(\d+)/docker/(info|version|containers/json|images/json|containers/([0-9a-f]+)/json)$')
# Consommation d'un conteneur (#93), d'après
# https://docs.docker.com/reference/api/engine/version/v1.47/#tag/Container/operation/ContainerStats
STATS = re.compile(r'^/api/endpoints/(\d+)/docker/containers/([0-9a-f]+)/stats$')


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

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        key = self.headers.get('X-API-Key')
        authorized = key in {k for k in (API_KEY, STANDARD_KEY) if k != ''}
        print(f'GET {path} key_ok={authorized}', flush=True)
        if not authorized:
            return self.reply(401, {'message': 'Unauthorized'})
        with open(FIXTURE, encoding='utf-8') as handle:
            data = json.load(handle)
        if path == '/api/endpoints':
            return self.reply(200, data['endpoints'])
        # Revue des accès (#81) : MOCK_STANDARD_KEY joue le jeton d'un utilisateur standard.
        access = data.get('access', {})
        standard = STANDARD_KEY != '' and self.headers.get('X-API-Key') == STANDARD_KEY
        me = access.get('me_standard' if standard else 'me', {})
        routes = {
            '/api/settings/public': access.get('settings_public', {}),
            '/api/users/me': me,
            '/api/teams': access.get('teams', []),
            '/api/team_memberships': [] if standard else access.get('team_memberships', []),
            '/api/endpoint_groups': access.get('endpoint_groups', []),
        }
        if path in routes:
            return self.reply(200, routes[path])
        if path == '/api/users':
            if standard:
                return self.reply(403, {'message': 'Permission denied to access users list'})
            return self.reply(200, access.get('users', []))
        match = TOKENS.match(path)
        if match:
            tokens = access.get('tokens', {}).get(match.group(1))
            if tokens is None or (standard and int(match.group(1)) != me.get('Id')):
                return self.reply(403, {'message': 'Permission denied to get user access tokens'})
            return self.reply(200, tokens)
        if path == '/api/stacks':
            return self.reply(200, data['stacks'])
        # Fichier d'une stack (#87) : refusé (403) pour une stack sans fichier dans le jeu de données.
        match = STACK_FILE.match(path)
        if match:
            content = data.get('stack_files', {}).get(match.group(1))
            if content is None:
                return self.reply(403, {'message': 'Access denied to resource'})
            return self.reply(200, {'StackFileContent': content})
        match = DOCKER.match(path)
        if match:
            endpoint = data['docker'].get(match.group(1))
            if endpoint is None:
                return self.reply(404, {'message': 'Unable to find an environment'})
            # Podman n'a pas de Swarm et répond 404, pas 503 (relevé sur Podman 6.2.1).
            if endpoint.get('podman', False) and match.group(2) == 'services':
                return self.reply(404, {'message': 'Not Found'})
            if not endpoint.get('swarm', False):
                return self.reply(503, {'message': 'This node is not a swarm manager.'})
            return self.reply(200, endpoint[match.group(2)])
        match = STATS.match(path)
        if match:
            stats = data['docker'].get(match.group(1), {}).get('stats', {}).get(match.group(2))
            if stats is None:
                return self.reply(404, {'message': 'No such container'})
            now = time.time()
            # « total_usage » : cumul en nanosecondes, ici celui d'un conteneur au débit constant.
            return self.reply(200, {
                'read': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(now)) + f'.{int(now % 1 * 1e9):09d}Z',
                'cpu_stats': {'cpu_usage': {'total_usage': int((now - 1700000000) * stats['cores'] * 1e9)}},
                'memory_stats': {'usage': stats['usage'], 'stats': {'inactive_file': stats['inactive_file']}},
            })
        match = STANDALONE.match(path)
        if match:
            endpoint = data['docker'].get(match.group(1))
            if endpoint is None:
                return self.reply(404, {'message': 'Unable to find an environment'})
            if match.group(3):
                detail = endpoint.get('inspect', {}).get(match.group(3))
                if detail is None:
                    return self.reply(404, {'message': 'No such container'})
                return self.reply(200, detail)
            key = match.group(2).split('/')[0]
            return self.reply(200, endpoint.get(key, {} if key in ('info', 'version') else []))
        return self.reply(404, {'message': 'Not found'})


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', PORT), Handler).serve_forever()
