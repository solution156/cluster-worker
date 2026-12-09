import pathlib, unittest, yaml

class Loader(yaml.SafeLoader):pass
Loader.add_multi_constructor('!',lambda loader,tag,node: ('reference',loader.construct_sequence(node)))
class PipelineSafetyTests(unittest.TestCase):
 def test_mr_executes_real_entrypoint_without_push_or_pull(self):
  doc=yaml.load((pathlib.Path(__file__).resolve().parents[1]/'.gitlab-ci.yml').read_text(),Loader=Loader)
  cmds=doc['build:smoke']['script']
  self.assertTrue(any('PUSH=false' in c and 'docker_build_workspace.py' in c for c in cmds if isinstance(c,str)))
  self.assertTrue(any('TEST_PULL=false' in c and 'image_test.py' in c and 'TEST_DIRECT_REQUIRED=true' in c for c in cmds if isinstance(c,str)))
 def test_full_build_is_blocked_before_registry_interaction(self):
  doc=yaml.load((pathlib.Path(__file__).resolve().parents[1]/'.gitlab-ci.yml').read_text(),Loader=Loader)
  first=doc['build:image']['script'][0]
  self.assertIsInstance(first,str)
  self.assertIn('exit 1',first)
  self.assertIn('Release blocked',first)
  self.assertIn('build:image',doc['verify:trivy']['needs'])
  self.assertIn('verify:trivy',doc['promote:harbor']['needs'])

if __name__=='__main__':unittest.main()
