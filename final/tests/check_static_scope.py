"""Host静态范围与声明/覆盖分层回归；纯函数，不连接Docker。"""
import contextlib,copy,io,json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import static_inventory as scan
IMAGE='sha256:'+'a'*64
class StaticScope(unittest.TestCase):
 def setUp(self):
  self.business={'image':IMAGE,'command':['business']}
  self.support={'image':IMAGE,'container_name':'sample-support','command':['support'],'labels':{'traceguard.instance':'sample'}}
  self.compose={'name':'sample','services':{'business':self.business,'renamed-support':self.support}}
  self.declared={'services':{'business':self.business}}
  self.template={'status':'VERIFIED','project':'sample','services':{'support-role':{'role':'support-role','container_id':'a'*64,'container_name':'sample-support','image_id':IMAGE,'command':['support'],'entrypoint':None,'configuration':copy.deepcopy(self.support)}}}
  self.assets=[{'asset_id':'service:'+n,'attributes':{}} for n in self.compose['services']]
 def selected(self,compose=None,declaration=None):
  return scan.protected_asset_scope(self.assets,compose or self.compose,declaration or self.declared,self.template,{'support-role'})
 def test_role_not_service_name(self):
  a,proof=self.selected();self.assertEqual([x['asset_id'] for x in a],['service:business']);self.assertEqual(proof[0]['asset_id'],'service:renamed-support')
 def test_declared_business_is_never_hidden(self):
  a,_=self.selected(declaration=self.compose);self.assertEqual(len(a),2)
 def test_wrong_image_command_or_project_is_retained(self):
  for field,value in [('image','sha256:'+'b'*64),('command',['ordinary']),('labels',{'traceguard.instance':'foreign'})]:
   c=copy.deepcopy(self.compose);c['services']['renamed-support'][field]=value
   a,_=self.selected(compose=c);self.assertEqual(len(a),2)
 def test_unrelated_asset_is_retained(self):
  self.assets.append({'asset_id':'service:other','attributes':{}});a,_=self.selected();self.assertIn('service:other',{x['asset_id'] for x in a})
class RiskStates(unittest.TestCase):
 def compare(self,current,risks=None):
  declared={'services':{'renamed-business':{'environment':{'JWT_SECRET':'change-me-weak-secret'}}}}
  return scan.compare_declaration_risks(declared,current,current,risks or [],[],[])
 def test_changed_override_without_provenance_is_unknown(self):
  rows=self.compare({'services':{'renamed-business':{'environment':{'JWT_SECRET':'secure-random-value-128-bit'}}}})
  self.assertEqual(len(rows),1);self.assertEqual(rows[0]['risk_state'],'UNKNOWN');self.assertNotIn('secure-random',json.dumps(rows))
 def test_no_override_evidence_is_unknown(self):
  rows=self.compare({'services':{'renamed-business':{'environment':{}}}})
  self.assertEqual(rows[0]['risk_state'],'UNKNOWN')
 def test_current_unknown_is_not_promoted(self):
  r={'risk_id':'TG-CONFIG-001:service:renamed-business','risk_state':'UNKNOWN'}
  rows=self.compare({'services':{'renamed-business':{'environment':{'JWT_SECRET':'change-me-weak-secret'}}}},[r]);self.assertEqual(rows[0]['risk_state'],'UNKNOWN')
 def test_null_override_does_not_prove_mitigation(self):
  rows=self.compare({'services':{'renamed-business':{'environment':{'JWT_SECRET':None}}}})
  self.assertEqual(rows[0]['risk_state'],'UNKNOWN')
class PublicScope(unittest.TestCase):
 def test_missing_declaration_keeps_unconfirmed_assets(self):
  with tempfile.TemporaryDirectory() as folder:
   root=Path(folder);(root/'mcp').mkdir();(root/'skills').mkdir();(root/'opspilot-app/api').mkdir(parents=True)
   (root/'opspilot-app/api/app.py').write_text('DEFAULT_MODEL="plain"')
   (root/'compose.json').write_text(json.dumps({'services':{'business':{}}}))
   err=io.StringIO()
   with contextlib.redirect_stderr(err):
    code=scan.main(['--view','source','--source-root',str(root),'--compose-json',str(root/'compose.json'),'--asset-scope','protected','--output',str(root/'out')])
   self.assertEqual(code,0);self.assertTrue((root/'out/assets.jsonl').exists());self.assertIn('service:business',(root/'out/assets.jsonl').read_text())
if __name__=='__main__':unittest.main()
