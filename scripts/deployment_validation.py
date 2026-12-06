"""Real container failures using the production release code and disposable resources."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess

from collect import inspect_snapshot


def exercise(command, run, container, model, project, temporary, snapshot, ready,
             port, context, request, passed, validate_isolation):
    # Load a private module instance: no production paths or records are opened.
    spec = importlib.util.spec_from_file_location(
        'disposable_deployment', Path(__file__).with_name('deploy_pi.py'))
    runtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runtime)
    runtime.DEPLOY_DIR = temporary / 'deployment'
    runtime.RELEASE_DIR = runtime.DEPLOY_DIR / 'releases'
    runtime.RELEASE_DIR.mkdir(mode=0o700, parents=True)
    lock_path = runtime.DEPLOY_DIR / '.deploy.lock'
    lock_path.touch(mode=0o600)

    def require(condition, message):
        if not condition:
            raise RuntimeError(message)

    validate_isolation(model, project)
    good = deepcopy(model)
    images = {}
    for service in ('api', 'proxy'):
        item = container(service)
        require(item['Config']['Labels']['com.docker.compose.project'] == project,
                'container is outside the disposable deployment project')
        images[service] = item['Image']
        good['services'][service]['image'] = item['Image']
        good['services'][service].pop('build', None)
    baseline = inspect_snapshot(snapshot)
    sequence = 0

    def candidate(configuration):
        nonlocal sequence
        validate_isolation(configuration, project)
        sequence += 1
        return runtime.save_candidate(configuration, f'{sequence:040x}', images)

    def activate(record, verify=ready):
        # Same locking invariant as the production deploy() caller.
        with lock_path.open('a') as lock:
            runtime.fcntl.flock(lock, runtime.fcntl.LOCK_EX | runtime.fcntl.LOCK_NB)
            runtime.activate_release(record, verify, project=project)

    def verify_data():
        output = run('exec', '-T', 'api', 'python3', '/app/scripts/snapshot.py',
                     '/data/vault.sqlite', capture=True).stdout
        target = temporary / 'deployment-check.sqlite'
        target.write_bytes(output)
        require(inspect_snapshot(target) == baseline, 'deployment changed synthetic vault state')
        status, _, _ = request(port, context, '/api/v1/vault')
        require(status == 401, 'deployment recovery weakened authentication')

    def recover(previous):
        record = candidate(deepcopy(good))
        activate(record)
        state = runtime.release_state()
        require(state['current'] == record and state['previous'] == previous
                and state['pending'] is None, 'forward recovery did not publish consistent state')
        verify_data()

    # Establish a real verified release before attempting failures.
    activate(candidate(deepcopy(good)))
    verify_data()
    passed('disposable baseline uses production release activation and exact image IDs')

    # A real Docker build error must never reach service shutdown or pending state.
    before = runtime.release_state()
    api_before = container('api')
    bad = deepcopy(good)
    context_dir = temporary / 'invalid-build'
    context_dir.mkdir()
    (context_dir / 'Dockerfile').write_text('DELIBERATELY_INVALID_DOCKERFILE_INSTRUCTION\n')
    bad['services']['api']['image'] = project + '-failed-build'
    bad['services']['api']['build'] = {'context': str(context_dir)}
    validate_isolation(bad, project)
    bad_file = temporary / 'failed-build.json'
    runtime.write_json(bad_file, bad)

    def build(*arguments):
        return command(['docker', 'compose', '--env-file', '/dev/null', '-p', project,
                        '-f', str(bad_file), *arguments], capture=True)

    try:
        runtime.build_images(build, bad)
    except subprocess.CalledProcessError:
        pass
    else:
        raise RuntimeError('invalid Dockerfile unexpectedly built')
    api_after = container('api')
    require(api_after['Id'] == api_before['Id']
            and api_after['State']['StartedAt'] == api_before['State']['StartedAt']
            and runtime.release_state() == before, 'failed build touched the active release')
    ready()
    verify_data()
    passed('real build failure preserves running container, successful record, and data')

    for failure in ('migration', 'startup', 'https'):
        configuration = deepcopy(good)
        api = configuration['services']['api']
        if failure == 'migration':
            api['entrypoint'] = ['python3', '-c', 'raise SystemExit(42)']
        elif failure == 'startup':
            api['command'] = ['deliberately-invalid-server-command']
            api['restart'] = 'no'
        record = candidate(configuration)
        before = runtime.release_state()

        def verify():
            ready()
            if failure == 'https':
                # The real local CA is deliberately absent from this trust store.
                request(port, ssl.create_default_context(), '/health')

        expected = ssl.SSLCertVerificationError if failure == 'https' else subprocess.CalledProcessError
        try:
            activate(record, verify)
        except expected:
            pass
        else:
            raise RuntimeError(f'{failure} failure did not fail deployment')
        state = runtime.release_state()
        require(state['current'] == before['current'] and state['previous'] == before['previous']
                and state['pending'] == record, 'failed deployment published success or lost its pending marker')
        for action in ('start', 'restart', 'stop'):
            try:
                runtime.manage(action, project=project)
            except RuntimeError as error:
                require('unverified deployment' in str(error), 'manual operation failed for an unexpected reason')
            else:
                raise RuntimeError('manual mutation bypassed pending deployment protection')
        runtime.manage('ps', project=project)
        if failure in ('migration', 'startup'):
            require(not container('api')['State']['Running'], 'failed API unexpectedly running')
        recover(before['current'])
        passed(f'real {failure} failure stays pending; forward recovery preserves data and authorization')
