import importlib.util
import os
import pathlib
import sys
import types
import unittest
from unittest import mock

try:
    import docker  # noqa: F401
except ModuleNotFoundError:
    sys.modules['docker'] = types.SimpleNamespace(errors=types.SimpleNamespace(DockerException=Exception))

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('image_test_under_test', ROOT / 'scripts/image_test.py')
image_test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image_test)

DEFAULT = {'TEST_DIRECT_ENTRYPOINT': '/worker', 'TEST_DIRECT_USER': '65532:65532',
           'TEST_DIRECT_EXIT': '1', 'TEST_DIRECT_MESSAGE': 'reason="database configuration unavailable"'}


def container(status=1, log=b'ERROR worker stopped reason="database configuration unavailable"\n'):
    c = mock.Mock()
    c.wait.return_value = {'StatusCode': status}
    c.logs.return_value = log
    c.attrs = {'State': {'Error': '', 'OOMKilled': False}}
    return c


def client_for(c, user='65532:65532', entrypoint=None):
    client = mock.Mock()
    client.images.get.return_value.attrs = {'Config': {'User': user,
        'Entrypoint': ['/worker'] if entrypoint is None else entrypoint, 'Cmd': None}}
    client.containers.create.return_value = c
    return client


class DirectEntrypointTests(unittest.TestCase):
    def call(self, c, **kw):
        fn = getattr(image_test, 'run_direct', None)
        self.assertTrue(callable(fn), 'run_direct must validate the real image entrypoint')
        client = client_for(c, **kw)
        with mock.patch.dict(os.environ, DEFAULT, clear=True), mock.patch.object(image_test, 'save_logs', return_value=c.logs().decode()):
            result = fn(client, 'cluster-worker', 'local/test:qa')
        return result, client

    def test_expected_db_failure_passes_without_overriding_entrypoint(self):
        c = container()
        result, client = self.call(c)
        self.assertIsNone(result)
        kwargs = client.containers.create.call_args.kwargs
        self.assertNotIn('entrypoint', kwargs)
        self.assertNotIn('command', kwargs)
        self.assertTrue(kwargs.get('network_disabled'))
        c.remove.assert_called_once_with(force=True)

    def test_rejects_unexpected_nonzero_and_wrong_message(self):
        for c in (container(status=127), container(log=b'exec /worker: no such file or directory')):
            with self.subTest(c=c): self.assertIsNotNone(self.call(c)[0])

    def test_rejects_user_root_or_wrong_entrypoint(self):
        for kwargs in ({'user': '0:0'}, {'entrypoint': ['/wrong']}):
            with self.subTest(kwargs=kwargs): self.assertIsNotNone(self.call(container(), **kwargs)[0])

    def test_rejects_oom_and_runtime_error(self):
        for state in ({'Error': '', 'OOMKilled': True}, {'Error': 'could not start', 'OOMKilled': False}):
            c = container(); c.attrs = {'State': state}
            with self.subTest(state=state): self.assertIsNotNone(self.call(c)[0])

    def test_cannot_start_binary_is_failure_and_container_is_removed(self):
        c = container(); c.start.side_effect = RuntimeError('exec failed')
        self.assertIsNotNone(self.call(c)[0])
        c.remove.assert_called_once_with(force=True)

    def test_missing_direct_expectations_fail_closed(self):
        fn = getattr(image_test, 'run_direct', None)
        self.assertTrue(callable(fn))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNotNone(fn(client_for(container()), 'cluster-worker', 'local/test:qa'))

    def test_legacy_shell_command_still_uses_sh_c(self):
        c = container(status=0, log=b'OK\n'); client = client_for(c)
        with mock.patch.dict(os.environ, {'TEST_CMD':'printf OK'}, clear=True), mock.patch.object(image_test, 'save_logs', return_value='OK'):
            self.assertIsNone(image_test.run_cmd(client, 'shell', 'local/test:qa'))
        self.assertEqual(client.containers.create.call_args.kwargs['entrypoint'], ['sh', '-c'])
        self.assertEqual(client.containers.create.call_args.kwargs['command'], ['printf OK'])

if __name__ == '__main__': unittest.main()
