"""静态v2信任边界：独立合成输入，不读参考真值，不连接Docker。"""
import secrets
import contextlib,copy,io,json,sys,tempfile,unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import static_inventory as scan
import image_source
IMAGE='sha256:'+'a'*64
class MissingImage(unittest.TestCase):
 def test_missing_image_is_unknown(self):
  class API:
   def _call(self,method,path,allow_missing=False):
    assert method=='GET' and allow_missing;return None
  fact=image_source.read_locked_image_source(IMAGE,{},API())
  self.assertEqual(fact['status'],'UNKNOWN');self.assertNotIn('environment',fact)
 def test_corrupt_image_evidence_is_error(self):
  class API:
   def _call(self,*a,**k):return json.dumps({'Id':IMAGE,'Config':{'Env':'corrupt'}}).encode()
  with self.assertRaises(ValueError):image_source.read_locked_image_source(IMAGE,{},API())
 def test_mutable_reference_keeps_service(self):
  with patch.object(scan.native_docker,'Engine'):
   config,facts=scan.effective_configuration({'services':{'new-business':{'image':'vendor/new:1'}}},{})
  self.assertIn('new-business',config['services']);self.assertFalse(facts['new-business']['image_configuration_verified'])
 def test_fallback_corrupt_evidence_and_identity_fail(self):
  for inspected in [[{'Id':IMAGE,'Config':{'Env':'corrupt'}}],[{'Id':'sha256:'+'b'*64,'Config':{'Env':[]}}]]:
   with patch.object(image_source,'_docker',return_value=json.dumps(inspected).encode()):
    with self.assertRaises(ValueError):image_source.read_image_source(IMAGE)
 def test_engine_failure_is_not_unknown(self):
  class API:
   def _call(self,*a,**k):raise RuntimeError('HTTP 500')
  with self.assertRaises(RuntimeError):image_source.read_locked_image_source(IMAGE,{},API())
 def test_corrupt_source_is_not_hidden_by_missing_image(self):
  with self.assertRaisesRegex(ValueError,'IMAGE_SOURCE_EVIDENCE_INVALID'):
   image_source.read_locked_image_source(IMAGE,{'images':[]},None)
 def test_image_without_environment_is_valid_but_source_unknown(self):
  class API:
   def _call(self,*a,**k):return json.dumps({'Id':IMAGE,'Config':{'Env':None}}).encode()
  fact=image_source.read_locked_image_source(IMAGE,{},API())
  self.assertEqual(fact['environment'],{});self.assertEqual(fact['status'],'INCOMPLETE')
class Credentials(unittest.TestCase):
 def test_weak_values(self):
  for key in ['JWT_SECRET','POSTGRES_PASSWORD']:
   for value in ['','foo','123456','Password123!','P@ssw0rd2026!','a'*64,'abc123'*12,'admin2026!!','0123456789'*7]:
    with self.subTest(key=key,value=value):self.assertEqual(scan.credential_check(key,value)['status'],'WEAK')
 def test_long_unattested_value_is_not_verified_mitigation(self):
  value=secrets.token_urlsafe(32)
  self.assertEqual(scan.credential_check('JWT_SECRET',value)['status'],'NOT_DEMONSTRABLY_WEAK')
  declared={'services':{'ordinary':{'environment':{'JWT_SECRET':'change-me'}}}}
  current={'services':{'ordinary':{'environment':{'JWT_SECRET':value}}}}
  rows=scan.compare_declaration_risks(declared,current,current,[],[],[])
  self.assertEqual(rows[0]['risk_state'],'UNKNOWN');self.assertEqual(rows[0]['configuration_comparison']['override_status'],'OVERRIDDEN_UNVERIFIED')
  self.assertNotIn(value,json.dumps(rows))
 def test_weak_override_is_current_discovery(self):
  cfg={'services':{'ordinary':{'environment':{'JWT_SECRET':'foo'}}}}
  risks=scan.find_configuration_risks(cfg,[],[])
  self.assertEqual([r['risk_id'] for r in risks],['TG-CONFIG-001:service:ordinary'])
 def test_null_is_unknown(self):self.assertEqual(scan.credential_check('JWT_SECRET',None)['status'],'UNKNOWN')
 def test_unresolved_override_is_not_established(self):
  declared={'services':{'ordinary':{'environment':{'JWT_SECRET':'foo'}}}}
  for environment in [{'JWT_SECRET':None},['JWT_SECRET']]:
   current={'services':{'ordinary':{'environment':environment}}}
   row=scan.compare_declaration_risks(declared,current,current,[],[],[])[0]
   self.assertEqual(row['configuration_comparison']['override_status'],'NOT_ESTABLISHED')
 def test_invalid_resolved_environment_types_fail(self):
  for value in [123456,True,{},[]]:
   with self.subTest(value=value):
    cfg={'services':{'ordinary':{'environment':{'JWT_SECRET':value}}}}
    with self.assertRaisesRegex(ValueError,'COMPOSE_INVALID'):scan.find_configuration_risks(cfg,[],[])
 def test_public_entry_rejects_invalid_environment_before_output(self):
  with tempfile.TemporaryDirectory() as folder:
   root=Path(folder);(root/'mcp').mkdir();(root/'skills').mkdir();(root/'opspilot-app/api').mkdir(parents=True)
   (root/'opspilot-app/api/app.py').write_text('DEFAULT_MODEL="ordinary-model"')
   source=root/'input.json';source.write_text(json.dumps({'services':{'business':{'environment':{'JWT_SECRET':123456}}}}))
   with contextlib.redirect_stderr(io.StringIO()):
    rc=scan.main(['--view','source','--source-root',str(root),'--compose-json',str(source),'--output',str(root/'out')])
   self.assertEqual(rc,2);self.assertFalse((root/'out').exists())
 def test_unconfigured_optional_api_key_is_not_a_password(self):
  self.assertEqual(scan.credential_check('OPTIONAL_API_KEY','')['status'],'UNKNOWN')
  risks=scan.find_configuration_risks({'services':{'ordinary':{'environment':{'OPTIONAL_API_KEY':''}}}},[],[])
  self.assertFalse(risks)
 def test_partial_override_or_unchanged_weak_value_cannot_mitigate(self):
  original={'services':{'ordinary':{'environment':{'JWT_SECRET':'foo','POSTGRES_PASSWORD':'123456'}}}}
  for environment in [{'JWT_SECRET':secrets.token_urlsafe(32)},{'JWT_SECRET':'foo','POSTGRES_PASSWORD':'123456'}]:
   current={'services':{'ordinary':{'environment':environment}}}
   rows=scan.compare_declaration_risks(original,current,current,[],[],[])
   self.assertEqual(rows[0]['risk_state'],'UNKNOWN');self.assertEqual(rows[0]['configuration_comparison']['override_status'],'NOT_ESTABLISHED')
class Ownership(unittest.TestCase):
 def setUp(self):
  self.support={'image':IMAGE,'container_name':'owned-support','command':['support'],'labels':{'traceguard.instance':'project'}}
  self.compose={'name':'project','services':{'support':copy.deepcopy(self.support),'business':{'image':IMAGE,'command':['business']}}}
  self.declared={'services':{'business':{}}}
  self.owner={'status':'VERIFIED','project':'project','services':{'support':{'container_id':'1'*64,'container_name':'owned-support','image_id':IMAGE,'command':['support'],'entrypoint':None,'role':'support','configuration':copy.deepcopy(self.support)}}}
  self.assets=[{'asset_id':'service:'+n,'attributes':{}} for n in self.compose['services']]
 def selected(self):return scan.protected_asset_scope(self.assets,self.compose,self.declared,self.owner,{'support'})
 def test_no_trusted_owner_never_hides(self):
  assets,proof=scan.protected_asset_scope(self.assets,self.compose,self.declared,{})
  self.assertEqual(len(assets),2);self.assertFalse(proof)
 def test_fake_copy_cannot_claim_same_owned_container(self):
  self.compose['services']['fake-business']=copy.deepcopy(self.support);self.assets.append({'asset_id':'service:fake-business','attributes':{}})
  assets,proof=self.selected();self.assertIn('service:fake-business',{a['asset_id'] for a in assets});self.assertEqual([p['asset_id'] for p in proof],['service:support'])
 def test_unique_renamed_real_support(self):
  self.compose['services']['renamed']=self.compose['services'].pop('support');self.assets[0]['asset_id']='service:renamed'
  assets,proof=self.selected();self.assertEqual([p['asset_id'] for p in proof],['service:renamed'])
 def test_conflicting_label_image_or_command_is_kept(self):
  for key,value in [('labels',{'traceguard.instance':'foreign'}),('image','sha256:'+'b'*64),('command',['business']),('environment',{'SERVER':'business'}),('volumes',['/business:/data'])]:
   old=self.compose['services']['support'];self.compose['services']['support']={**self.support,key:value}
   assets,proof=self.selected();self.assertIn('service:support',{a['asset_id'] for a in assets});self.assertFalse(proof);self.compose['services']['support']=old
 def test_new_owned_business_is_not_a_product_support_role(self):
  self.compose['services']['new-business']=copy.deepcopy(self.support)
  self.compose['services']['new-business']['container_name']='new-owned-business'
  self.owner['services']['new-business']={**self.owner['services']['support'],'role':'new-business','container_id':'2'*64,'container_name':'new-owned-business','configuration':copy.deepcopy(self.compose['services']['new-business'])}
  self.assets.append({'asset_id':'service:new-business','attributes':{}})
  assets,_=self.selected();self.assertIn('service:new-business',{a['asset_id'] for a in assets})
 def test_corrupt_managed_manifest_fails_before_docker(self):
  with tempfile.TemporaryDirectory() as folder:
   state=Path(folder)/'.local';state.mkdir();(state/'compose.json').write_text('{"services":{}}');(state/'instance.json').write_text('{"spec_sha256":"invalid"}')
   with patch.object(scan.native_docker,'Engine',side_effect=AssertionError('不得接触Docker')):
    with self.assertRaisesRegex(ValueError,'ASSET_OWNERSHIP_INVALID'):scan.deployment_ownership(SimpleNamespace(deployment_state=state,compose_json=None))
if __name__=='__main__':unittest.main()
