import importlib.util
import json
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('deploy_pi', Path(__file__).resolve().parents[1] / 'scripts/deploy_pi.py')
deployment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deployment)


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / '.env.pi').write_text('VAULT_API_IMAGE=stale-tag\n')
        (self.root / 'root.crt').write_text('trusted existing CA')
        for name, value in (('DEPLOY_DIR', self.root), ('RELEASE_DIR', self.root / 'releases')):
            patcher = patch.object(deployment, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def exercise(self, fail=None, address='192.168.50.10', check_only=False, pinned=True,
                 commit='a' * 40, architecture='arm64'):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            if fail and fail in command:
                raise subprocess.CalledProcessError(1, command)
            if '--format' in command:
                output = json.dumps({'services': {
                    'api': {'environment': {'VAULT_ORIGIN': 'https://vault.home.arpa'},
                            'image': 'private-vault-api:' + commit,
                            'build': {'args': {'RUST_IMAGE': 'rust@sha256:' + 'a' * 64,
                                               'RUNTIME_IMAGE': 'debian@sha256:' + 'b' * 64}}},
                    'proxy': {'ports': [{'host_ip': address}],
                              'image': 'private-vault-proxy:' + commit,
                              'build': {'args': {'CADDY_IMAGE': 'caddy@sha256:' + 'c' * 64
                                                if pinned else 'caddy:latest'}}}}})
            elif 'inspect' in command:
                output = json.dumps([{'Id': 'sha256:' + ('1' if 'api' in command[-1] else '2') * 64,
                                      'Os': 'linux', 'Architecture': architecture}])
            elif command[0] == 'curl':
                self.assertEqual(deployment.release_state()['pending']['commit'], commit)
                self.assertNotIn('verified_at', deployment.release_state()['pending'])
                self.assertIn('--cacert', command)
                self.assertEqual(Path(command[command.index('--cacert') + 1]).name, 'root.crt')
                self.assertNotIn('-k', command)
                output = '{"status":"ok"}'
            else:
                output = b'certificate'
            return subprocess.CompletedProcess(command, 0, stdout=output)

        with patch.object(deployment.subprocess, 'check_output', return_value=commit), \
                patch.object(deployment.subprocess, 'run', side_effect=run):
            if fail:
                with self.assertRaises(subprocess.CalledProcessError):
                    deployment.deploy(check_only=check_only)
            elif address in ('0.0.0.0', '8.8.8.8', '::') or not pinned or architecture != 'arm64':
                with self.assertRaises(RuntimeError):
                    deployment.deploy()
            else:
                deployment.deploy(check_only=check_only)
        return calls

    def test_build_migrate_restart_and_verified_health_in_order(self):
        calls = self.exercise()
        self.assertEqual([c[12] for c in calls if 'compose' in c and '/dev/null' not in c],
                         ['config', 'build'])
        runtime = [c[10] for c in calls if 'compose' in c and '/dev/null' in c]
        self.assertEqual(runtime, ['config', 'stop', 'run', 'up'])
        self.assertEqual(calls[-1][0], 'curl')
        self.assertTrue(all('down' not in c and '--volumes' not in c for c in calls))

    def test_build_failure_does_not_stop_live_api(self):
        calls = self.exercise(fail='build')
        self.assertFalse(any('stop' in c for c in calls))
        self.assertIsNone(deployment.release_state()['pending'])

    def test_migration_failure_does_not_restart_incompatible_server(self):
        calls = self.exercise(fail='migrate')
        self.assertFalse(any('up' in c for c in calls))

    def test_wildcard_publication_fails_before_build(self):
        self.assertEqual(len(self.exercise(address='0.0.0.0')), 1)

    def test_public_and_ipv6_addresses_fail_before_build(self):
        for address in ('8.8.8.8', '::'):
            self.assertEqual(len(self.exercise(address=address)), 1)

    def test_unpinned_base_image_fails_before_build(self):
        self.assertEqual(len(self.exercise(pinned=False)), 1)

    def test_preflight_does_not_build_or_stop_services(self):
        self.assertEqual(len(self.exercise(check_only=True)), 1)

    def test_failed_https_check_fails_deployment(self):
        self.exercise(fail='curl')
        self.assertIsNone(deployment.release_state()['current'])
        self.assertIsNotNone(deployment.release_state()['pending'])

    def test_success_records_exact_images_and_previous_release(self):
        self.exercise()
        first = deployment.release_state()['current']
        self.exercise(commit='b' * 40)
        state = deployment.release_state()
        self.assertEqual(state['previous'], first)
        self.assertEqual(state['current']['commit'], 'b' * 40)
        self.assertIsNone(state['pending'])
        self.assertIn('verified_at', state['current'])
        snapshot = deployment.RELEASE_DIR / state['current']['compose']
        resolved = json.loads(snapshot.read_text())
        for service in ('api', 'proxy'):
            self.assertEqual(resolved['services'][service]['image'], state['current']['images'][service])
            self.assertNotIn('build', resolved['services'][service])
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)

    def test_migration_failure_preserves_success_and_blocks_manual_start(self):
        self.exercise()
        current = deployment.release_state()['current']
        self.exercise(fail='migrate', commit='b' * 40)
        self.assertEqual(deployment.release_state()['current'], current)
        with patch.object(deployment.subprocess, 'run') as run:
            with self.assertRaises(RuntimeError):
                deployment.manage('start')
            run.assert_not_called()
            deployment.manage('ps')
            self.assertTrue(run.called)

    def test_manual_start_uses_recorded_config_despite_stale_environment(self):
        self.exercise()
        state = deployment.release_state()
        with patch.dict('os.environ', {'VAULT_API_IMAGE': 'stale:tag'}), \
                patch.object(deployment.subprocess, 'run') as run:
            deployment.manage('start')
        command = run.call_args.args[0]
        self.assertEqual(command[command.index('-f') + 1],
                         str(deployment.RELEASE_DIR / state['current']['compose']))
        self.assertIn('--no-build', command)
        self.assertIn('never', command)

    def test_wrong_architecture_fails_before_stopping_or_recording(self):
        calls = self.exercise(architecture='amd64')
        self.assertFalse(any('stop' in c for c in calls))
        self.assertIsNone(deployment.release_state()['pending'])

    def test_missing_release_and_corrupt_state_fail_closed(self):
        with self.assertRaises(RuntimeError):
            deployment.manage('start')
        deployment.RELEASE_DIR.mkdir(mode=0o700)
        (deployment.RELEASE_DIR / 'state.json').write_text('{')
        with self.assertRaises(json.JSONDecodeError):
            deployment.manage('start')

    def test_interrupted_atomic_write_preserves_previous_record(self):
        path = self.root / 'record.json'
        deployment.write_json(path, {'current': 'old'})
        with patch.object(deployment.os, 'replace', side_effect=OSError('synthetic write failure')):
            with self.assertRaises(OSError):
                deployment.write_json(path, {'current': 'new'})
        self.assertEqual(json.loads(path.read_text()), {'current': 'old'})
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),
                         ['.env.pi', 'record.json', 'root.crt'])

    def test_recorded_path_cannot_escape_release_directory(self):
        deployment.RELEASE_DIR.mkdir(mode=0o700)
        (self.root / 'outside.json').write_text('{}')
        (deployment.RELEASE_DIR / 'linked.json').symlink_to(self.root / 'outside.json')
        for path in ('../outside.json', str(self.root / 'outside.json'), 'linked.json'):
            with self.assertRaises(RuntimeError):
                deployment.runtime_compose({'compose': path})

    @unittest.skipUnless(shutil.which('docker'), 'Docker CLI required for Compose roundtrip')
    def test_real_compose_roundtrip_preserves_volumes_and_literal_environment(self):
        if subprocess.run(['docker', 'compose', 'version'], capture_output=True, timeout=30).returncode:
            self.skipTest('Docker Compose plugin unavailable')
        repository = Path(__file__).resolve().parents[1]
        resolved = json.loads(subprocess.run([
            'docker', 'compose', '--env-file', str(repository / '.env.pi.example'),
            '-p', 'private-vault', '-f', str(repository / 'compose.yaml'),
            '-f', str(repository / 'deploy/compose.pi.yaml'), 'config', '--format', 'json',
        ], check=True, capture_output=True, text=True, timeout=30).stdout)
        expected_volumes = resolved['volumes']
        expected_networks = resolved['networks']
        for service in ('api', 'proxy'):
            resolved['services'][service].pop('build')
            resolved['services'][service]['image'] = 'sha256:' + '1' * 64
        # Serialized Compose configuration escapes literal dollar signs already.
        literal = '$$PATH $${UNSET_VALUE}'
        resolved['services']['api']['environment']['LITERAL_TEST'] = literal
        deployment.RELEASE_DIR.mkdir(mode=0o700)
        deployment.write_json(deployment.RELEASE_DIR / 'compose.json', resolved)
        command = deployment.runtime_compose({'compose': 'compose.json'})
        reread = json.loads(subprocess.run([*command, 'config', '--format', 'json'], check=True,
                            capture_output=True, text=True, timeout=30,
                            env=dict(os.environ, UNSET_VALUE='changed')).stdout)
        self.assertEqual(reread['volumes'], expected_volumes)
        self.assertEqual(reread['networks'], expected_networks)
        self.assertEqual(reread['services']['api']['environment']['LITERAL_TEST'],
                         literal)

    def test_overlapping_deployment_fails_before_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env.pi').write_text('')
            (root / 'root.crt').write_text('trusted existing CA')
            with (root / '.deploy.lock').open('a') as lock:
                deployment.fcntl.flock(lock, deployment.fcntl.LOCK_EX)
                with patch.object(deployment, 'DEPLOY_DIR', root), \
                        patch.object(deployment.subprocess, 'run') as run:
                    with self.assertRaises(BlockingIOError):
                        deployment.deploy()
                    run.assert_not_called()
