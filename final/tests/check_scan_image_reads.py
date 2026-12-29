"""一次扫描复用不可变镜像事实；下一次必须重新读取实际配置。"""
import json, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import static_inventory as scan
image = 'sha256:' + 'a' * 64
compose = {'services': {'a': {'image': image, 'environment': {'VALUE': 'override'}}, 'b': {'image': image}}}
observed = []
def source(*args):
    observed.append(args[0])
    return {'status': 'INCOMPLETE', 'environment': {'VALUE': str(len(observed))}}
with patch.object(scan.native_docker, 'Engine'), patch.object(scan, 'read_locked_image_source', side_effect=source):
    first, facts = scan.effective_configuration(compose, {})
    assert len(observed) == 1, observed
    assert first['services']['a']['environment']['VALUE'] == 'override'
    assert first['services']['b']['environment']['VALUE'] == '1'
    second, _ = scan.effective_configuration(compose, {})
    assert len(observed) == 2
    assert second['services']['b']['environment']['VALUE'] == '2'
    assert facts['a']['image_configuration_verified'] and facts['b']['image_configuration_verified']
print(json.dumps({'status': 'PASS', 'groups': 2, 'docker_requests': 0}))
