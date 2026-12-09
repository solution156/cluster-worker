import importlib.util,json,os,pathlib,tempfile,unittest
from unittest import mock
ROOT=pathlib.Path(__file__).resolve().parents[1]
ENV={'HARBOR_REGISTRY':'registry.invalid','HARBOR_PROJECT':'example','HARBOR_USER':'fixture','HARBOR_PASSWORD':'fixture','CANDIDATE_TAG':'v1.2.3-p123','FINAL_TAG':'v1.2.3','ALLOW_OVERWRITE':'false'}

def module():
 spec=importlib.util.spec_from_file_location('promote_under_test',ROOT/'scripts/harbor_promote.py')
 mod=importlib.util.module_from_spec(spec)
 with mock.patch.dict(os.environ,ENV,clear=True):spec.loader.exec_module(mod)
 return mod

class InventoryPromotionTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')); self.addCleanup(self.tmp.cleanup)
  self.root=pathlib.Path(self.tmp.name); self.inventory=self.root/'built-images.txt';self.digestfile=self.root/'verified.json';self.output=self.root/'images.txt'
  self.digest='sha256:'+'a'*64
  self.inventory.write_text('cluster-worker\n');self.digestfile.write_text(json.dumps({'cluster-worker':self.digest}))
  self.env={'BUILT_IMAGES_FILE':str(self.inventory),'VERIFIED_DIGESTS_FILE':str(self.digestfile),'IMAGES_FILE':str(self.output)}
 def test_only_inventory_repo_promoted_and_read_back(self):
  m=module();calls=[];refs=[]
  def digest(repo,ref):
   refs.append((repo,ref))
   if ref=='v1.2.3-p123':return self.digest
   return self.digest if calls else None
  def call(method,path,body=None):calls.append((method,path,body));return 201,{}
  with mock.patch.dict(os.environ,self.env,clear=True),mock.patch.object(m,'list_repositories',side_effect=AssertionError('project-wide listing forbidden')),mock.patch.object(m,'artifact_digest',side_effect=digest),mock.patch.object(m,'call',side_effect=call):m.main()
  self.assertTrue(refs);self.assertEqual({r[0] for r in refs},{'cluster-worker'})
  self.assertIn(self.digest,self.output.read_text());self.assertEqual(len(calls),1)
 def test_mismatched_scan_digest_never_writes(self):
  m=module();self.digestfile.write_text(json.dumps({'cluster-worker':'sha256:'+'b'*64}))
  with mock.patch.dict(os.environ,self.env,clear=True),mock.patch.object(m,'artifact_digest',return_value=self.digest),mock.patch.object(m,'call') as call:
   with self.assertRaises(SystemExit):m.main()
   call.assert_not_called();self.assertFalse(self.output.exists())
 def test_extra_inventory_rejected(self):
  m=module();self.inventory.write_text('cluster-worker\nunrelated\n')
  with mock.patch.dict(os.environ,self.env,clear=True),mock.patch.object(m,'call') as call:
   with self.assertRaises(SystemExit):m.main()
   call.assert_not_called()

 def test_conflicting_final_tag_rejected_before_write(self):
  m=module()
  def digest(repo,ref):return self.digest if ref=='v1.2.3-p123' else 'sha256:'+'f'*64
  with mock.patch.dict(os.environ,self.env,clear=True),mock.patch.object(m,'artifact_digest',side_effect=digest),mock.patch.object(m,'call') as call:
   with self.assertRaises(SystemExit):m.main()
   call.assert_not_called();self.assertFalse(self.output.exists())
 def test_failed_registry_readback_prevents_release_output(self):
  m=module();results=iter([self.digest,None,'sha256:'+'f'*64])
  with mock.patch.dict(os.environ,self.env,clear=True),mock.patch.object(m,'artifact_digest',side_effect=lambda *a:next(results)),mock.patch.object(m,'call',return_value=(201,{})):
   with self.assertRaises(SystemExit):m.main()
   self.assertFalse(self.output.exists())
 def test_insecure_transport_and_nonrelease_tag_rejected(self):
  for override in ({'HARBOR_SCHEME':'http'},{'HARBOR_TLS_VERIFY':'false'},{'FINAL_TAG':'main-abcdef'}):
   with self.subTest(override=override):
    spec=importlib.util.spec_from_file_location('promote_bad',ROOT/'scripts/harbor_promote.py')
    m=importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ,ENV|override,clear=True):
     with self.assertRaises(SystemExit):spec.loader.exec_module(m)

if __name__=='__main__':unittest.main()
