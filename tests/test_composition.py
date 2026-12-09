import copy
import importlib.util
import os
import pathlib
import tempfile
import unittest

import yaml

HERE = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('check_composition', HERE / 'tools/check_composition.py')
assert spec is not None and spec.loader is not None
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def deployment(name, binary, image, secret):
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name},
            'spec': {'replicas': 1, 'template': {'spec': {
                'containers': [{'name': name, 'command': ['/' + binary], 'image': image}],
                'volumes': [{'name': 'db', 'secret': {'secretName': secret}}]}}}}


class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR'))
        self.addCleanup(self.tmp.cleanup)
        self.file = pathlib.Path(self.tmp.name) / 'objects.yaml'
        self.api = deployment('api', 'api', 'api-image', 'api-db')
        self.worker = deployment('worker', 'worker', 'worker-image', 'worker-db')

    def inspect(self, profile, *objects):
        self.file.write_text(yaml.safe_dump_all(objects), encoding='utf-8')
        return checker.inspect([self.file], profile, 'dbaas-system')

    def test_profiles(self):
        self.assertEqual(self.inspect('runtime-only', {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': 'runtime'}}), (1, 0, 0))
        self.assertEqual(self.inspect('legacy', self.api, self.worker), (2, 1, 1))
        self.assertEqual(self.inspect('postgresql-pilot', self.api, self.worker), (2, 1, 1))
        with self.assertRaises(ValueError): self.inspect('runtime-only', self.worker)

    def test_distinct_writers_and_duplicate_objects_rejected(self):
        other = copy.deepcopy(self.worker)
        other['metadata']['name'] = 'other-worker'
        with self.assertRaisesRegex(ValueError, 'found 2'):
            self.inspect('postgresql-pilot', self.api, self.worker, other)
        with self.assertRaisesRegex(ValueError, 'duplicate resource'):
            self.inspect('postgresql-pilot', self.api, self.worker, self.worker)

    def test_multiple_replicas_rejected(self):
        self.worker['spec']['replicas'] = 2
        with self.assertRaisesRegex(ValueError, 'one Deployment replica'):
            self.inspect('postgresql-pilot', self.api, self.worker)

    def test_pilot_requires_separate_image_and_db_secret(self):
        pod = self.worker['spec']['template']['spec']
        pod['containers'][0]['image'] = 'api-image'
        with self.assertRaisesRegex(ValueError, 'separate image'):
            self.inspect('postgresql-pilot', self.api, self.worker)
        pod['containers'][0]['image'] = 'worker-image'
        pod['volumes'][0]['secret']['secretName'] = 'api-db'
        with self.assertRaisesRegex(ValueError, 'distinct DB Secret'):
            self.inspect('postgresql-pilot', self.api, self.worker)


if __name__ == '__main__':
    unittest.main()
