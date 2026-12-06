#!/usr/bin/env python3
"""Deploy a verified checkout using the Pi's existing project and private config."""
import argparse
from datetime import datetime, timezone
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

DEPLOY_DIR = Path('/opt/private-vault')
RELEASE_DIR = Path('/var/lib/private-vault-ci/releases')


def write_json(path, value):
    """Publish a complete file atomically and durably on the same filesystem."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            json.dump(value, output, indent=2)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def release_state():
    path = RELEASE_DIR / 'state.json'
    if not path.exists():
        return {'version': 1, 'current': None, 'previous': None, 'pending': None}
    state = json.loads(path.read_text())
    if state.get('version') != 1:
        raise RuntimeError('Unsupported release state version')
    return state


def runtime_compose(record, project='private-vault'):
    # A recorded snapshot must stay inside the private releases directory.
    relative = Path(record['compose'])
    if relative.is_absolute() or '..' in relative.parts:
        raise RuntimeError('Invalid recorded Compose path')
    snapshot = RELEASE_DIR / relative
    if not snapshot.resolve().is_relative_to(RELEASE_DIR.resolve()) or not snapshot.is_file():
        raise RuntimeError('Recorded Compose snapshot is missing')
    return ['docker', '--context', 'default', 'compose', '--env-file', '/dev/null',
            '-p', project, '-f', str(snapshot)]


def manage(action, project='private-vault'):
    with (DEPLOY_DIR / '.deploy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = release_state()
        if action == 'status':
            print(json.dumps(state, indent=2))
            return
        if state['pending'] and action not in ('ps', 'logs'):
            raise RuntimeError('An unverified deployment exists; inspect status and recover before changing services')
        record = state['pending'] or state['current']
        if record is None:
            raise RuntimeError('No tracked release yet; complete a Jenkins deployment first')
        commands = {
            'ps': ['ps'], 'logs': ['logs', '--tail', '100', 'api', 'proxy'],
            'start': ['up', '--detach', '--no-build', '--pull', 'never', '--wait',
                      '--wait-timeout', '90', 'api', 'proxy'],
            'stop': ['stop', '--timeout', '30', 'api', 'proxy'],
            'restart': ['restart', '--timeout', '30', 'api', 'proxy'],
        }
        subprocess.run([*runtime_compose(record, project), *commands[action]], check=True, timeout=180)


def build_images(run, resolved):
    """Finish both builds before any release or running-service mutation."""
    run('build', '--pull', 'api', 'proxy')
    images = {}
    for service in ('api', 'proxy'):
        tag = resolved['services'][service]['image']
        metadata = json.loads(subprocess.run(
            ['docker', '--context', 'default', 'image', 'inspect', tag],
            check=True, capture_output=True, text=True, timeout=30).stdout)[0]
        image = metadata['Id']
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image) or (
                metadata['Os'], metadata['Architecture']) != ('linux', 'arm64'):
            raise RuntimeError('Expected a local linux/arm64 image with a sha256 ID')
        images[service] = image
        resolved['services'][service]['image'] = image
        resolved['services'][service].pop('build', None)
    return images


def save_candidate(resolved, revision, images):
    directory = Path(tempfile.mkdtemp(prefix=revision + '-', dir=RELEASE_DIR))
    snapshot = directory / 'compose.json'
    # Compose's serialized config already escapes literal dollar signs.
    write_json(snapshot, resolved)
    return {'commit': revision, 'images': images,
            'compose': str(snapshot.relative_to(RELEASE_DIR))}


def activate_release(candidate, verify_health, project='private-vault'):
    """Caller holds the deployment lock; validation drills supply an isolated project."""
    state = release_state()
    runtime = runtime_compose(candidate, project)
    subprocess.run([*runtime, 'config', '--quiet'], check=True, timeout=30)
    # Persist before migrations so an interruption cannot enable an unsafe old start.
    state['pending'] = candidate
    write_json(RELEASE_DIR / 'state.json', state)

    def run_runtime(*args):
        return subprocess.run([*runtime, *args], check=True, timeout=180)

    run_runtime('stop', '--timeout', '30', 'api')
    run_runtime('run', '--rm', '--no-deps', '--pull', 'never', 'api', 'migrate')
    run_runtime('up', '--detach', '--no-build', '--pull', 'never', '--wait',
                '--wait-timeout', '90', 'api', 'proxy')
    verify_health()
    candidate['verified_at'] = datetime.now(timezone.utc).isoformat()
    write_json(RELEASE_DIR / 'state.json', {
        'version': 1, 'current': candidate, 'previous': state['current'], 'pending': None,
    })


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
        RELEASE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        if RELEASE_DIR.is_symlink() or RELEASE_DIR.stat().st_mode & 0o077:
            raise RuntimeError('Release directory must be private (mode 0700) and not a symlink')
        release_state()  # Reject corrupt state before building.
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
        images = build_images(run, resolved)
        candidate = save_candidate(resolved, revision, images)

        def verify_health():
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

        activate_release(candidate, verify_health)
        print(f'Deployed {revision}; verified HTTPS health; existing volumes preserved.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Validate configuration without deploying')
    mode.add_argument('--manage', choices=('status', 'ps', 'logs', 'start', 'stop', 'restart'),
                      help='Operate the recorded release without using checkout image tags')
    arguments = parser.parse_args()
    if arguments.manage:
        manage(arguments.manage)
    else:
        deploy(check_only=arguments.check)
