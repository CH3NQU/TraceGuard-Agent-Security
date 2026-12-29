"""实例选择的路径边界、显式优先级和多实例拒绝；无 Docker 请求。"""
import json, os, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import native_docker as docker

with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
    root = Path(directory)
    local = root / '.local'
    local.mkdir()
    assert docker.selected_state(root) == local
    for name in ['old', 'current']:
        (local / name).mkdir()
        (local / name / 'instance.json').write_text('{}')
    try:
        docker.selected_state(root)
    except ValueError as error:
        assert str(error).startswith('STATE_SELECTION_REQUIRED')
    else:
        raise AssertionError('multiple instances silently selected')
    (local / 'current-instance.json').write_text(json.dumps({'state_dir': 'current'}))
    assert docker.selected_state(root) == local / 'current'
    with patch.dict(os.environ, {'TRACEGUARD_STATE_DIR': str(local / 'old')}):
        assert docker.selected_state(root) == local / 'old'
    for selected in ['../../outside', str(root / 'outside')]:
        (local / 'current-instance.json').write_text(json.dumps({'state_dir': selected}))
        try:
            docker.selected_state(root)
        except ValueError as error:
            assert str(error).startswith('STATE_PATH_INVALID')
        else:
            raise AssertionError('escaped state accepted')
    with patch.dict(os.environ, {'TRACEGUARD_STATE_DIR': str(root / 'outside')}):
        try:
            docker.selected_state(root)
        except ValueError:
            pass
        else:
            raise AssertionError('explicit escaped state accepted')
print(json.dumps({'status': 'PASS', 'groups': 5, 'docker_requests': 0}))
