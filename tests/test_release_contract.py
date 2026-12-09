import importlib.util, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('release_contract',ROOT/'scripts/release_contract.py')
contract=importlib.util.module_from_spec(spec);spec.loader.exec_module(contract)

class ReleaseContractTests(unittest.TestCase):
 def setUp(self):
  d='sha256:'+'a'*64
  self.doc={'schema':1,'component':'cluster-worker','source_project':'group/worker','source_sha':'b'*40,'release_tag':'v1.2.3','pipeline_id':123,'image':'harbor.invalid/tenant/cluster-worker@'+d,'scan_digest':d,'smoke_digest':d,'signature_digest':d,'evidence':{'scan_sha256':'d'*64,'smoke_sha256':'e'*64,'signature_sha256':'f'*64},'chart':{'version':'1.2.3','sha256':'c'*64},'inventory':['cluster-worker']}
  self.policy={'source_project':'group/worker','image_repository':'harbor.invalid/tenant/cluster-worker'}
 def test_consistent_full_digest(self):
  self.assertEqual(contract.validate(self.doc,self.policy),self.doc['image'])
 def test_mismatch_and_scope_fail(self):
  for field,value in [('scan_digest','sha256:'+'f'*64),('smoke_digest','sha256:'+'f'*64),('signature_digest','sha256:'+'f'*64),('image','harbor.invalid/tenant/other@sha256:'+'a'*64),('source_project','other/worker'),('release_tag','main'),('source_sha','short'),('pipeline_id',0),('inventory',['cluster-worker','unrelated'])]:
   with self.subTest(field=field):
    x=dict(self.doc);x[field]=value
    with self.assertRaises(ValueError):contract.validate(x,self.policy)
 def test_wrong_chart_or_extras_rejected(self):
  for value in ({'version':'1.2.3','sha256':'short'},{'version':'not-semver','sha256':'c'*64}):
   x=dict(self.doc);x['chart']=value
   with self.assertRaises(ValueError):contract.validate(x,self.policy)
  x=dict(self.doc);x['unverified']=True
  with self.assertRaises(ValueError):contract.validate(x,self.policy)

if __name__=='__main__':unittest.main()
