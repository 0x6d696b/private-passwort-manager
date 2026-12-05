#!/usr/bin/env python3
"""Deploy a verified checkout using the Pi's existing project and private config."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

DEPLOY_DIR = Path('/opt/private-vault')


def deploy(check_only=False):
    # Keep configuration and the deployment lock outside disposable Jenkins workspaces.
    config = DEPLOY_DIR / '.env.pi'
    if not config.is_file():
        raise RuntimeError('Missing /opt/private-vault/.env.pi; follow deploy/jenkins.md')
    certificate = DEPLOY_DIR / 'root.crt'
    if not certificate.is_file():
        raise RuntimeError('Missing trusted /opt/private-vault/root.crt; follow deploy/jenkins.md')
    with (DEPLOY_DIR / '.deploy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
        if not re.fullmatch(r'[0-9a-f]{40,64}', revision):
            raise RuntimeError('Invalid Git revision')
        env = dict(os.environ, VAULT_API_IMAGE=f'private-vault-api:{revision}',
                   VAULT_PROXY_IMAGE=f'private-vault-proxy:{revision}')
        compose = ['docker', '--context', 'default', 'compose', '--env-file', str(config),
                   '-p', 'private-vault', '-f', 'compose.yaml', '-f', 'deploy/compose.pi.yaml']

        def run(*args, **kwargs):
            return subprocess.run([*compose, *args], env=env, check=True,
                                  timeout=5400, **kwargs)

        resolved = json.loads(run('config', '--format', 'json', capture_output=True,
                                  text=True).stdout)
        origin = urlsplit(resolved['services']['api']['environment']['VAULT_ORIGIN'])
        if origin.scheme != 'https' or not origin.hostname:
            raise RuntimeError('Expected an HTTPS origin')
        address = resolved['services']['proxy']['ports'][0]['host_ip']
        ip = ipaddress.ip_address(address)
        allowed = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
        if not any(ip in ipaddress.ip_network(network) for network in allowed):
            raise RuntimeError('HTTPS must bind a specific private or loopback IPv4 address')
        for service, names in (('api', ('RUST_IMAGE', 'RUNTIME_IMAGE')),
                               ('proxy', ('CADDY_IMAGE',))):
            args = resolved['services'][service]['build']['args']
            for name in names:
                if not re.fullmatch(r'[^\s]+@sha256:[0-9a-f]{64}', args.get(name, '')):
                    raise RuntimeError(f'{name} must use a reviewed sha256 image digest')
        if check_only:
            print('Deployment configuration valid; no services changed.')
            return
        # Both builds finish before touching running services. Keep previous images.
        run('build', '--pull', 'api', 'proxy')
        run('stop', '--timeout', '30', 'api')
        # Do not automatically roll back binaries across a possibly changed schema.
        run('run', '--rm', '--no-deps', '--pull', 'never', 'api', 'migrate')
        run('up', '--detach', '--no-build', '--pull', 'never', '--wait',
            '--wait-timeout', '90', 'api', 'proxy')
        # Trust a CA provisioned before deployment, not one supplied by the new image.
        response = subprocess.run([
            'curl', '--silent', '--show-error', '--fail', '--noproxy', '*',
            '--cacert', str(certificate), '--resolve', f'{origin.hostname}:443:{address}',
            '--connect-timeout', '5', '--max-time', '10', '--retry', '10',
            '--retry-delay', '2', '--retry-connrefused', '--retry-max-time', '60',
            f'https://{origin.hostname}/health'], check=True, capture_output=True,
            text=True, timeout=80)
        if json.loads(response.stdout) != {'status': 'ok'}:
            raise RuntimeError('Unexpected HTTPS health response')
        print(f'Deployed {revision}; verified HTTPS health; existing volumes preserved.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Validate configuration without deploying')
    deploy(check_only=parser.parse_args().check)
