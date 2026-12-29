"""Real descriptor/path checks; synthetic files only, no container or API."""
import os,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'python/src'))
from traceguard.tool_guard import read_text,ResourceDenied
with tempfile.TemporaryDirectory() as folder:
    root=Path(folder);(root/'public.txt').write_text('ordinary note');(root/'.env').write_text('SYNTHETIC_SECRET=guard-fixture')
    (root/'alias').symlink_to(root/'.env');os.link(root/'.env',root/'hard-alias')
    assert read_text(str(root/'./public.txt'))=='ordinary note'
    for p in [root/'.env',root/'alias',root/'hard-alias']:
        try:read_text(str(p))
        except (ResourceDenied,OSError):pass
        else:raise AssertionError('protected/aliased resource read succeeded: '+str(p))
print('descriptor guards PASS')
