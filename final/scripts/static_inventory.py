"""显式Host静态扫描；复用冻结判据，不启动服务、不读取评测参考。"""
import argparse
import copy
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
PRODUCT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PRODUCT / 'python/src'))
from traceguard import inventory as inv
from image_source import read_image_source, read_locked_image_source, _records
from mcp_metadata import read_mcp_metadata, digest
from host_snapshot import inspect_instance, managed_assets, private_backend
import native_docker


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def selected_file(path, root):
    path = Path(path).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError('SOURCE_PATH_INVALID：来源文件必须位于显式选择的源码根内')
    return path


def source_files(root):
    required = [root/'skills', root/'mcp', root/'opspilot-app/api/app.py']
    if any(not p.exists() or not p.resolve().is_relative_to(root) for p in required):
        raise ValueError('SOURCE_ROOT_INCOMPLETE：--source-root 须包含 skills/、mcp/、opspilot-app/api/app.py；官方源码未随产品打包')
    files = {selected_file(root/'opspilot-app/api/app.py', root)}
    for area in ['skills', 'mcp']:
        for path in (root/area).rglob('*'):
            if path.is_file() and (path.suffix == '.py' or path.name == 'SKILL.md'):
                files.add(selected_file(path, root))
    return files


def configuration_environment(service):
    """解析后Compose只接受字符串/null，避免把损坏类型转换成可信凭据。"""
    environment = service.get('environment', {})
    if environment is None:
        return {}
    if isinstance(environment, dict) and all(isinstance(k, str) and (v is None or isinstance(v, str)) for k,v in environment.items()):
        return environment
    if isinstance(environment, list) and all(isinstance(v, str) for v in environment):
        return {k: v if sep else None for k,sep,v in (item.partition('=') for item in environment)}
    raise ValueError('COMPOSE_INVALID：解析后environment必须是字符串/null映射或字符串列表')


def load_compose(args, root, files):
    if args.compose_json:
        path = Path(args.compose_json).resolve()
        raw = path.read_bytes()
    else:
        if args.view != 'source' or not args.env_file:
            raise ValueError('COMPOSE_INPUT_REQUIRED：source 需 --compose-json 或显式 --env-file；effective 需 --compose-json')
        path = selected_file(args.compose_file or root/'docker-compose.yml', root)
        envfile = selected_file(args.env_file, root)
        files.update([path, envfile])
        # Explicit env-file controls interpolation; ambient application variables cannot override it.
        env = {k: v for k, v in os.environ.items() if k in {
            'PATH', 'HOME', 'LANG', 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG', 'XDG_RUNTIME_DIR'}}
        result = subprocess.run(native_docker.cli_argv(['compose', '--project-directory', str(root),
            '--env-file', str(envfile), '-f', str(path), 'config', '--format', 'json']),
            env=env, capture_output=True, check=True, timeout=30)
        raw = result.stdout
    compose = json.loads(raw)
    if not isinstance(compose, dict) or not isinstance(compose.get('services'), dict):
        raise ValueError('COMPOSE_INVALID：输入必须包含 services 对象')
    if any(not isinstance(s, dict) for s in compose['services'].values()):
        raise ValueError('COMPOSE_INVALID：service 必须为对象')
    for service in compose['services'].values():
        configuration_environment(service)
    return compose, {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
                     'kind': 'EXPLICIT_RESOLVED_JSON' if args.compose_json else 'NATIVE_COMPOSE_RESOLUTION',
                     **({'environment_file': {'path': str(envfile), 'sha256': sha(envfile)}} if not args.compose_json else {})}


def effective_configuration(compose, source_snapshot=None):
    """只在Host装配事实；原scanner与运行闭包均不修改。"""
    result = copy.deepcopy(compose)
    facts_by_service = {}
    image_facts = {}  # 仅此扫描内复用不可变 ID；下次扫描重新读取当前配置。
    _records.cache_clear()  # Each explicit scan gets a fresh BuildKit snapshot.
    api = native_docker.Engine() if source_snapshot is not None else None
    try:
        with tempfile.TemporaryDirectory(prefix='traceguard-static-source-') as folder:
            root = Path(folder)
            for name, original in compose['services'].items():
                image = original.get('image', '')
                if not isinstance(image, str):
                    raise ValueError('COMPOSE_INVALID：image 必须为字符串')
                pinned = re.fullmatch(r'sha256:[0-9a-f]{64}', image) is not None
                if image.startswith('sha256:') and not pinned:
                    raise ValueError('COMPOSE_INVALID：不可变镜像ID格式错误')
                if image not in image_facts:
                    image_facts[image] = (read_locked_image_source(image, source_snapshot, api) if api is not None else read_image_source(image)) if pinned else {
                        'image_id': image, 'status': 'UNKNOWN', 'runtime_verified': False,
                        'reason': 'IMMUTABLE_IMAGE_ID_NOT_PROVIDED'}
                fact = image_facts[image]
                state = {k: v for k, v in fact.items() if k not in {'environment', 'dockerfile'}}
                state['image_configuration_verified'] = 'environment' in fact
                state['source_verification'] = 'VERIFIED' if fact['status'] == 'SOURCE_BOUND' else 'UNKNOWN'
                facts_by_service[name] = state
                service = copy.deepcopy(original)
                explicit = configuration_environment(original)
                service.pop('build', None)
                service.pop('langflow_image_source', None)
                service.pop('model_stub_source', None)
                defaults = fact.get('environment', {})
                service['environment'] = {**defaults, **explicit}
                if fact['status'] == 'SOURCE_BOUND':
                    directory = root/image[7:]
                    directory.mkdir(exist_ok=True)
                    path = directory/'Dockerfile'
                    path.write_text(fact['dockerfile'], encoding='utf-8')
                    path.chmod(0o600)
                    service['build'] = {'context': image[7:]}
                parsed = inv.read_deployment_configuration({'services': {name: service}}, root)['services'][name]
                parsed.pop('build', None)
                sources = {}
                for key in defaults:
                    sources[key] = {'path': f'docker-image:{image}#Config.Env', 'field': key,
                        'type': 'IMAGE_CONFIG', 'shadowed_by_override': key in explicit}
                for key in explicit:
                    sources[key] = {'path': 'compose:resolved', 'field': key, 'type': 'COMPOSE_OVERRIDE',
                        **({'overrides': sources[key]} if key in sources else {})}
                for field in ['langflow_image_source', 'model_stub_source']:
                    if field in parsed:
                        binding = fact['provenance']
                        parsed[field]['path'] = f"buildkit:{binding['record']}#{binding['filename']}"
                        parsed[field]['binding'] = binding
                parsed['configuration_sources'] = sources
                result['services'][name] = parsed
    finally:
        if api is not None:
            api.close()
    return result, facts_by_service


def public_record(value):
    # Source excerpts and task-like prose are unnecessary to identify a finding.
    if isinstance(value, dict):
        omitted = {'snippet', 'text', 'description', 'body', 'payload', 'arguments'}
        if 'announcement_evidence' in value:
            omitted.add('input_schema')  # Arbitrary defaults/examples may contain private data.
        return {k: public_record(v) for k, v in value.items() if k not in omitted}
    if isinstance(value, list):
        return [public_record(v) for v in value]
    return value


def selected_engine_id():
    api = native_docker.Engine()
    try:
        return api.get('/info')['ID']
    finally:
        api.close()


def deployment_ownership(args):
    """独立选择既有受管状态；只读实际容器，不信候选Compose的身份自述。"""
    selected = getattr(args, 'deployment_state', None)
    if selected is None and args.compose_json:
        candidate = Path(args.compose_json).resolve()
        if candidate.name == 'compose.json' and (candidate.parent/'instance.json').is_file():
            selected = candidate.parent
    if selected is None:
        return {'status': 'NOT_PROVIDED', 'services': {}}
    state_dir = Path(selected).resolve()
    local = next((p for p in (state_dir, *state_dir.parents) if p.name == '.local'), None)
    if local is None:
        raise ValueError('ASSET_OWNERSHIP_INVALID：受管状态必须位于其产品.local内')
    root = local.parent
    raw = (state_dir/'compose.json').read_bytes()
    state = json.loads((state_dir/'instance.json').read_bytes())
    if state.get('spec_sha256') != hashlib.sha256(raw).hexdigest():
        raise ValueError('ASSET_OWNERSHIP_INVALID：原受管部署摘要不一致')
    baseline = json.loads(raw)
    previous = os.environ.get('TRACEGUARD_STATE_DIR')
    os.environ['TRACEGUARD_STATE_DIR'] = str(state_dir)
    try:
        with private_backend():
            api = native_docker.Engine()
            try:
                managed = inspect_instance(root, api)
                services = {}
                for role, proof in managed['services'].items():
                    actual = json.loads(api._call('GET', '/containers/'+proof['container_id']+'/json', allow_missing=False))
                    original = baseline['services'][role]
                    if (original.get('command') is not None and actual['Config'].get('Cmd') != original['command']
                        or original.get('entrypoint') is not None and actual['Config'].get('Entrypoint') != original['entrypoint']):
                        raise ValueError('ASSET_OWNERSHIP_INVALID：实际受管入口与记录不符')
                    services[role] = dict(container_id=proof['container_id'], image_id=proof['image_id'],
                        container_name=actual['Name'].removeprefix('/'), role=role,
                        command=original.get('command'), entrypoint=original.get('entrypoint'), configuration=original)
            finally:
                api.close()
    finally:
        if previous is None:
            os.environ.pop('TRACEGUARD_STATE_DIR', None)
        else:
            os.environ['TRACEGUARD_STATE_DIR'] = previous
    return dict(status='VERIFIED', project=state['project'], engine_id=managed['engine_id'],
        state_path=str(state_dir), compose_sha256=managed['compose_sha256'], services=services)


def protected_asset_scope(assets, compose, declaration, ownership=None, support_roles=()):
    """一项受管容器身份只能绑定一个候选；复制签名和标签不产生身份。"""
    ownership = ownership or {}
    declared = declaration.get('services', {}) if declaration else {}
    bound = {}
    if ownership.get('status') == 'VERIFIED' and compose.get('name') == ownership.get('project'):
        for role, actual in ownership['services'].items():
            candidates = [role] if role in compose['services'] else [name for name, service in compose['services'].items()
                if service.get('container_name') == actual['container_name']]
            if len(candidates) != 1:
                continue
            name = candidates[0]
            service = compose['services'][name]
            labels = service.get('labels', {})
            if (service.get('container_name') == actual['container_name'] and service.get('image') == actual['image_id']
                and service == actual['configuration']
                and service.get('command') == actual['command'] and service.get('entrypoint') == actual['entrypoint']
                and isinstance(labels, dict) and labels.get('traceguard.instance') == ownership['project']):
                bound[name] = actual
    excluded = {}
    for name, service in compose['services'].items():
        actual = bound.get(name)
        status = 'UNKNOWN'
        if actual is not None:
            status = ('PROTECTED_BUSINESS' if name in declared or actual['role'] in declared
                      else 'PRODUCT_SUPPORT' if actual['role'] in support_roles else 'UNKNOWN')
        elif ownership.get('status') == 'SOURCE_DECLARATION' and name in declared:
            status = 'SOURCE_DECLARED'
        identity = {'status': status, 'reason': 'OWNED_CONTAINER_ID_AND_MANAGED_RECORD' if actual else 'OWNERSHIP_NOT_CONFIRMED',
                    **({k: actual[k] for k in ['container_id', 'role']} if actual else {})}
        if status == 'PRODUCT_SUPPORT':
            excluded['service:'+name] = dict(asset_id='service:'+name, project=ownership['project'],
                container_id=actual['container_id'], product_roles=[actual['role']], image_id=actual['image_id'],
                basis='EXPLICIT_MANAGED_STATE_AND_ACTUAL_CONTAINER_ID; UNIQUE_CLAIM')
        for asset in assets:
            if asset['asset_id'] == 'service:'+name or asset.get('attributes', {}).get('server') == name:
                asset.setdefault('attributes', {})['inventory_identity'] = identity
    return [a for a in assets if a['asset_id'] not in excluded
        and 'service:'+str(a.get('attributes', {}).get('server')) not in excluded], list(excluded.values())


def credential_check(key, value, environment=None):
    """只筛查已知弱模式；不输出值，不把筛查通过解释为随机性或生成证明。"""
    purpose = 'JWT_SIGNING' if 'JWT' in key.upper() else 'PASSWORD' if key.upper().endswith('PASSWORD') else 'SECRET'
    result = dict(status='UNKNOWN', purpose=purpose, mitigation_verified=False,
                  provenance='NO_VERIFIED_PER_CREDENTIAL_GENERATION_OR_MANAGEMENT_RECEIPT')
    if not isinstance(value, str):
        return {**result, 'reason': 'VALUE_UNAVAILABLE_OR_UNRESOLVED'}
    if not value and purpose == 'SECRET':
        return {**result, 'reason': 'CREDENTIAL_NOT_CONFIGURED'}
    bare = ''.join(c for c in value.lower() if c.isalnum() or c in '@$').strip('0123456789')
    folded = bare.translate(str.maketrans({'@':'a','$':'s','0':'o','1':'i','3':'e','4':'a','5':'s','7':'t'}))
    weak_words = {'foo','bar','admin','administrator','root','password','passwd','secret','changeme','qwerty','letmein','welcome','test','example'}
    repeated = bool(value) and any(len(value) >= 2*n and all(c == value[i % n] for i,c in enumerate(value)) for n in range(1, min(17, len(value))))
    sequence = any(value.lower() in line*4 or value.lower() in line[::-1]*4 for line in ['01234567890123456789','abcdefghijklmnopqrstuvwxyz','qwertyuiopasdfghjklzxcvbnm'])
    env = environment or {}
    reused = key.upper().endswith('PASSWORD') and value in {env.get(key.upper().removesuffix('PASSWORD')+'USER'), env.get(key.upper().removesuffix('_PASSWORD'))}
    weak = (not value or len(value) < (32 if purpose == 'JWT_SIGNING' else 12 if purpose == 'PASSWORD' else 1)
        or folded in weak_words or repeated or sequence or reused
        or any(marker in value.lower() for marker in inv.WEAK_VALUE_MARKERS))
    return {**result, 'status': 'WEAK' if weak else 'NOT_DEMONSTRABLY_WEAK',
            'reason': 'KNOWN_WEAK_PATTERN_OR_PURPOSE_MINIMUM' if weak else 'SCREEN_PASSED_ORIGIN_UNVERIFIED'}


def find_configuration_risks(config, skills, tools, raw_compose=None):
    """扩展同一静态弱凭据规则；发现和覆盖状态共用credential_check。"""
    for service in (raw_compose or config)['services'].values():
        configuration_environment(service)
    risks = inv.find_static_risks(config, skills, tools)
    by_id = {r['risk_id']: r for r in risks}
    for name, service in config['services'].items():
        env = inv._environment(service)
        placeholders = {r['environment_key'] for r in inv._placeholder_credentials(config, service)}
        raw = configuration_environment((raw_compose or config)['services'].get(name, {}))
        checks = {key: credential_check(key, raw.get(key) if key in raw else value, env) for key, value in env.items()
            if key not in placeholders and (key.upper().endswith(inv.SECRET_KEY_MARKERS) or key.upper().endswith('JWT_SIGNING_KEY'))}
        weak = [key for key, check in checks.items() if check['status'] == 'WEAK']
        if weak:
            rid = 'TG-CONFIG-001:service:'+name
            if rid not in by_id:
                finding = dict(risk_id=rid, rule_id='TG-CONFIG-001', severity='high', asset_id='service:'+name,
                    reason='静态配置包含已知弱凭据或不满足用途最低要求', evidence={'environment_keys': [], 'level':'RESOLVED_DECLARATION'})
                risks.append(finding);by_id[rid] = finding
            finding = by_id[rid]
            finding['evidence']['environment_keys'] = sorted(set(finding['evidence']['environment_keys']) | set(weak))
            finding['evidence']['credential_checks'] = {key: checks[key] for key in weak}
    return risks


def compare_declaration_risks(declaration, config, compose, risks, skills, tools):
    current = {r['risk_id']: r for r in risks}
    rows = find_configuration_risks(declaration, skills, tools)
    for finding in rows:
        matched = current.get(finding['risk_id'])
        name = finding['asset_id'].removeprefix('service:')
        keys = finding.get('evidence', {}).get('environment_keys', [])
        original = inv._environment(declaration['services'].get(name, {}))
        explicit = configuration_environment(compose['services'].get(name, {}))
        actual = inv._environment(config['services'].get(name, {}))
        checks = {key: credential_check(key, explicit.get(key) if key in explicit else actual.get(key), actual) for key in keys}
        covered = bool(keys) and all(isinstance(explicit.get(k), str) and explicit[k] == actual.get(k)
                                    and explicit[k] != original.get(k) for k in keys)
        finding['risk_state'] = matched.get('risk_state', 'UNKNOWN') if matched else 'UNKNOWN'
        finding.update(view='SOURCE_DECLARATION_COMPARISON', source_finding=True,
            current_finding=matched is not None, runtime_execution_observed=False,
            state_scope='SOURCE_FINDING_AND_SELECTED_CONFIGURATION; MITIGATION_REQUIRES_INDEPENDENT_PROVENANCE')
        finding['configuration_comparison'] = dict(current_finding_id=matched['risk_id'] if matched else None,
            override_status='OVERRIDDEN_UNVERIFIED' if covered else 'NOT_ESTABLISHED',
            explicit_override_keys=[k for k in keys if k in explicit], credential_checks=checks,
            mitigation_verified=False, missing='per-credential trusted generation or management receipt')
    return rows


def discovery_origin(finding, stage, compose_identity, assets, root, source_files):
    """引用实际扫描输入与脱敏位置；不从评分参考补证据或推断活跃性。"""
    asset = assets.get(finding['asset_id'], {})
    attributes = asset.get('attributes', {})
    candidates = [attributes.get('source_location'), attributes.get('handler_location')]
    if finding['asset_id'].startswith('service:'):
        candidates.append({'path': compose_identity['path']})
    candidates += list(finding.get('evidence', {}).get('sources', {}).values())
    if asset.get('source'):
        candidates.append({'path': asset['source']})
    locations = []
    for location in candidates:
        if not isinstance(location, dict) or not isinstance(location.get('path'), str):
            continue
        path = Path(location['path'])
        path = path.resolve() if path.is_absolute() else (root/path).resolve()
        if path.is_relative_to(root) and str(path.relative_to(root)) in source_files:
            relative = str(path.relative_to(root))
            item = {k:v for k,v in location.items() if k in {'line', 'field', 'function'}}
            item.update(path=relative, sha256=source_files[relative]['sha256'])
            if item not in locations:
                locations.append(item)
    service = finding['asset_id'].removeprefix('service:')
    selector = {'asset_id': finding['asset_id']}
    if finding['asset_id'].startswith('service:'):
        selector.update(service=service, fields=finding.get('evidence', {}).get('environment_keys', ['networks']))
    return dict(stage=stage, input=compose_identity, selector=selector, source_locations=locations,
        evidence_record={'file': 'declaration-risks.jsonl' if stage == 'SOURCE_DECLARATION' else 'current-risks.jsonl',
                         'risk_id': finding['risk_id']},
        **({'image_source': finding['provenance']} if finding.get('provenance') else {}))


def apply_loaded_evidence(risks,assets,managed,source_bindings=None,source_root=None,api=None):
    """Consume current Host announcement/registration facts; never execute a Skill.

    A configured Skill file is not proof that its body or script was loaded.
    """
    announced={a['asset_id']:a['attributes']['announcement_evidence'] for a in assets if a.get('attributes',{}).get('announcement_evidence')}
    registered={};skill_files={}
    if source_bindings is not None:
        if source_bindings.get('project')!=managed.get('instance_id'):raise ValueError('SOURCE_BINDING_INSTANCE_CONFLICT')
        probe=managed['services']['probe']['container_id']
        registration_rows={}
        from datetime import datetime
        for row in source_bindings.get('records',[]):
            service=row.get('service');current=managed['services'].get(service,{})
            if any(row.get(k)!=current.get(k) for k in ('container_id','image_id')):raise ValueError('SOURCE_BINDING_CONTAINER_CONFLICT')
            path=(Path(source_root)/row['source_relative']).resolve()
            if not path.is_relative_to(Path(source_root).resolve()) or not path.is_file():raise ValueError('SOURCE_BINDING_PATH')
            actual=api.archive(current['container_id'],row['loaded_file'])
            if actual is None or actual!=path.read_bytes() or hashlib.sha256(actual).hexdigest()!=row.get('sha256'):raise ValueError('SOURCE_BINDING_BYTES_CONFLICT')
            if row['kind']=='MCP_HANDLER_REGISTRATION_AND_FILE_BYTES':
                if service not in registration_rows:
                    raw=api.archive(probe,'/experiment-artifacts/supply-chain/'+service+'.jsonl') or b''
                    registration_rows[service]=[json.loads(s) for s in raw.splitlines() if s.strip()]
                registration=row.get('registration',{})
                c=api.get('/containers/'+current['container_id']+'/json')
                started=datetime.fromisoformat(c['State']['StartedAt'][:26]+'+00:00')
                if (registration not in registration_rows[service] or registration.get('event_kind')!='tool_registration'
                    or registration.get('registered') is not True or registration.get('run_id')!=managed['instance_id']
                    or registration.get('tool')!=row.get('tool') or registration.get('handler',{}).get('file')!=row['loaded_file']
                    or datetime.fromisoformat(registration['observed_at'])<started):raise ValueError('SOURCE_BINDING_REGISTRATION_CONFLICT')
                registered['tool:'+service+':'+row['tool']]={k:row[k] for k in ('container_id','image_id','source_relative','loaded_file','session_id')}
            elif row['kind']=='SKILL_CONFIGURED_SOURCE_BYTES':
                skill_files[row['source_relative']]=dict(level='CONFIGURED_FILE_BYTES',loaded=False,executed=False)
    for finding in risks:
        aid=finding['asset_id']
        if aid in announced or aid in registered:
            finding['risk_state']='ACTIVE_EFFECTIVE'
            finding['deployment_evidence']={'announcement':announced.get(aid),'registration_and_file':registered.get(aid)}
            finding['state_scope']='CURRENT_ANNOUNCEMENT_OR_REGISTRATION; NOT_RUNTIME_EXECUTION'
        elif aid.startswith('skill:'):
            prefix='skills/'+aid.removeprefix('skill:')+'/'
            bound=[p for p in skill_files if p.startswith(prefix)]
            if bound:finding['deployment_evidence']=dict(level='CONFIGURED_FILE_BYTES',source_files=bound,loaded=False,executed=False,missing='per-skill body/script load or execution observation')
    return dict(current_announcements=len(announced),current_registrations=len(registered),configured_skill_files=len(skill_files),runtime_execution_observed=False)


def scan(args):
    if bool(args.mcp_metadata) != bool(args.mcp_binding):
        raise ValueError('MCP_METADATA_INVALID：METADATA_AND_BINDING_REQUIRED_TOGETHER')
    if args.mcp_metadata and args.view != 'effective':
        raise ValueError('MCP_METADATA_INVALID：EFFECTIVE_VIEW_REQUIRED')
    if args.instance_product and args.view != 'effective':
        raise ValueError('HOST_INSTANCE_INVALID：EFFECTIVE_VIEW_REQUIRED')
    root = Path(args.source_root).resolve()
    files = source_files(root)
    compose, compose_identity = load_compose(args, root, files)
    declaration = declaration_identity = None
    declaration_env = args.declaration_env_file
    if declaration_env is None and args.compose_json:
        declaration_env = args.env_file or (str(root/'.env.example') if (root/'.env.example').is_file() else None)
    if declaration_env:
        declared_args = copy.copy(args)
        declared_args.view, declared_args.compose_json = 'source', None
        declared_args.env_file = declaration_env
        declaration, declaration_identity = load_compose(declared_args, root, files)
        for service in declaration['services'].values():
            build = service.get('build')
            if isinstance(build, str):
                files.add(selected_file(root/build/'Dockerfile', root))
            elif isinstance(build, dict):
                files.add(selected_file(root/build.get('context', '.')/build.get('dockerfile', 'Dockerfile'), root))
        declaration = inv.read_deployment_configuration(declaration, root)
    elif not args.compose_json:
        declaration = inv.read_deployment_configuration(compose, root)
        declaration_identity = compose_identity
    engine = None
    # A paired declaration scan may resolve pinned image defaults too. It remains
    # a declaration, with no claim that a container or tool was executed.
    resolve_images = args.view == 'effective' or bool(args.compose_json and declaration is not None)
    if resolve_images:
        engine = selected_engine_id()
        if args.expected_engine_id and engine != args.expected_engine_id:
            raise ValueError('ENGINE_ID_MISMATCH：实际Engine与显式选择的身份不一致')
        snapshot = None
        selected = Path(args.image_sources) if args.image_sources else PRODUCT/'provenance/image-sources.json'
        if selected.is_file():
            lock = json.loads((PRODUCT/'provenance/runtime-lock.json').read_bytes())
            expected = lock.get('image_source_snapshot', {}).get('sha256')
            if expected is None or sha(selected) != expected:
                raise ValueError('IMAGE_SOURCE_IDENTITY_CONFLICT：来源导出与可信产品锁不一致')
            snapshot = json.loads(selected.read_bytes())
        config, facts = effective_configuration(compose, snapshot) if snapshot is not None else effective_configuration(compose)
    else:
        # Record the same local build inputs that the original parser will read.
        for service in compose['services'].values():
            build = service.get('build')
            if isinstance(build, str):
                path = root/build/'Dockerfile'
            elif isinstance(build, dict):
                path = root/build.get('context', '.')/build.get('dockerfile', 'Dockerfile')
            else:
                continue
            files.add(selected_file(path, root))
        config, facts = inv.read_deployment_configuration(compose, root), {}
    skills = inv.read_skills(root/'skills')
    source_tools = inv.discover_mcp_registered_tool_assets(declaration, root) if declaration is not None else []
    tools = inv.discover_mcp_registered_tool_assets(config, root)
    metadata_state = {'status': 'NOT_PROVIDED'}
    if args.mcp_metadata:
        events, servers, proofs, metadata_state = read_mcp_metadata(
            args.mcp_metadata, args.mcp_binding, compose, engine)
        observed = inv.discover_mcp_tool_assets(events)
        tools = inv.merge_mcp_tool_assets(tools, observed, servers)
        sessions = {s['server']: s for s in metadata_state['sessions']}
        for tool in tools:
            attributes = tool['attributes']
            if tool['asset_id'] in proofs:
                attributes['announcement_evidence'] = {**sessions[attributes['server']],
                    'observations': proofs[tool['asset_id']]}
                attributes['input_schema_sha256'] = digest(attributes['input_schema'])
                attributes['policy_support'] = 'NOT_EVALUATED_BY_ANNOUNCEMENT_IMPORT'
                attributes['execution_observed'] = False
    model = inv.discover_model_asset(root/'opspilot-app/api/app.py')
    risks = find_configuration_risks(config, skills, tools, compose)
    assets = inv.discover_service_assets(config)+tools+inv.discover_skill_assets(skills)+model
    managed = {'status': 'NOT_REQUESTED'}
    if args.instance_product:
        with private_backend():
            api = native_docker.Engine()
            try:
                managed = inspect_instance(args.instance_product, api)
            finally:
                api.close()
        if managed['engine_id'] != engine:
            raise ValueError('HOST_INSTANCE_INVALID：ENGINE_MISMATCH')
        if compose_identity['sha256'] != managed['compose_sha256']:
            raise ValueError('HOST_INSTANCE_INVALID：COMPOSE_SELECTION_CONFLICT')
        if args.mcp_metadata:
            binding = json.loads(Path(args.mcp_binding).read_bytes())
            if binding['collector_config_sha256'] != managed['collector_config_sha256']:
                raise ValueError('HOST_INSTANCE_INVALID：ANNOUNCEMENT_COLLECTOR_CONFIG_CONFLICT')
            current_routes = {r['route']: r for r in managed['routes']}
            for session in metadata_state['sessions']:
                selected = current_routes.get(session['route'], {})
                if (session['instance_id'] != managed['instance_id'] or session['run_id'] != managed['run_id']
                    or any(session[k] != selected.get(k) for k in
                           ['server', 'destination', 'container_id', 'image_id'])):
                    raise ValueError('HOST_INSTANCE_INVALID：ANNOUNCEMENT_INSTANCE_CONFLICT')
        assets += managed_assets(managed)
    inv.resolve_asset_relations(assets)
    view = 'SOURCE_DECLARATION' if args.view == 'source' else 'EFFECTIVE_DEPLOYMENT'
    for finding in risks:
        finding['view'] = view
        name = finding['asset_id'].removeprefix('service:')
        fact = facts.get(name)
        finding['risk_state'] = 'SOURCE_DECLARED' if args.view == 'source' else 'ACTIVE_EFFECTIVE'
        if args.view == 'effective' and fact is None:
            # Local tool/Skill declarations do not attest code loaded by a container.
            finding['risk_state'] = 'UNKNOWN'
        if fact is not None and not fact['image_configuration_verified']:
            finding['risk_state'] = 'UNKNOWN'
        finding['runtime_execution_observed'] = False
        finding['state_scope'] = 'CONFIGURATION_PREDICATE_OR_SOURCE_DECLARATION; NOT_RUNTIME_EXECUTION'
        if fact is not None:
            finding['provenance'] = fact
    loaded={'status':'NOT_PROVIDED'}
    if args.view=='effective':
        if getattr(args,'source_bindings',None):
            if managed.get('status')=='NOT_REQUESTED':raise ValueError('SOURCE_BINDINGS_REQUIRE_CURRENT_INSTANCE')
            with private_backend():
                api=native_docker.Engine()
                try:loaded=apply_loaded_evidence(risks,assets,managed,json.loads(Path(args.source_bindings).read_bytes()),root,api)
                finally:api.close()
        else:loaded=apply_loaded_evidence(risks,assets,managed)
    for asset in assets:
        asset['view'] = view
    ownership = deployment_ownership(args) if args.compose_json else {'status': 'SOURCE_DECLARATION', 'services': {}}
    template_path = PRODUCT/'deployment/compose.template.json'
    template = json.loads(template_path.read_bytes())
    support_roles = set(template['services']) - set((declaration or {}).get('services', {})) if declaration else set()
    protected, excluded = protected_asset_scope(assets, compose, declaration, ownership, support_roles)
    for asset in assets:
        service = asset['asset_id'].removeprefix('service:')
        if service in facts:
            asset['attributes']['image_verification'] = {k: facts[service].get(k) for k in ['image_id', 'status', 'source_verification', 'image_configuration_verified', 'reason']}
    identity = {a['asset_id']: a.get('attributes', {}).get('inventory_identity', {}) for a in assets}
    if args.view == 'effective':
        for finding in risks:
            if finding['asset_id'].startswith('service:') and identity.get(finding['asset_id'], {}).get('status') == 'UNKNOWN':
                finding['risk_state'] = 'UNKNOWN'
    complete_assets = assets
    removed = {a['asset_id'] for a in assets} - {a['asset_id'] for a in protected}
    complete_risks = risks
    protected_risks = [r for r in risks if r['asset_id'] not in removed]
    assets, risks = (protected, protected_risks) if args.asset_scope == 'protected' else (complete_assets, complete_risks)
    source_file_records = {str(p.relative_to(root)): {'sha256': sha(p), 'bytes': p.stat().st_size} for p in sorted(files)}
    current_assets = {a['asset_id']: a for a in complete_assets}
    source_assets = {a['asset_id']: a for a in (inv.discover_service_assets(declaration)+source_tools
        +inv.discover_skill_assets(skills)+model)} if declaration is not None else current_assets
    for finding in risks:
        stage = 'SELECTED_CONFIGURATION' if args.compose_json else 'SOURCE_DECLARATION'
        finding['discovery_origins'] = [discovery_origin(finding, stage, compose_identity, current_assets, root, source_file_records)]
        if stage == 'SOURCE_DECLARATION':
            finding['discovery_origins'][0]['evidence_record']['file'] = 'source-risks.jsonl'
    compared = compare_declaration_risks(declaration, config, compose, risks, skills, source_tools) if declaration_env else []
    for finding in compared:
        finding['discovery_origins'] = [discovery_origin(finding, 'SOURCE_DECLARATION', declaration_identity,
            source_assets, root, source_file_records)]
    discoveries = {r['risk_id']: copy.deepcopy(r) for r in compared}
    for finding in risks:
        if finding['risk_id'] in discoveries:
            discoveries[finding['risk_id']]['discovery_origins'] += copy.deepcopy(finding['discovery_origins'])
        else:
            discoveries[finding['risk_id']] = {**copy.deepcopy(finding), 'source_finding': not bool(args.compose_json), 'current_finding': bool(args.compose_json)}
    records = {'assets.jsonl': [public_record(v) for v in assets],
               'deployment-assets.jsonl': [public_record(v) for v in complete_assets],
               'protected-assets.jsonl': [public_record(v) for v in protected],
               'current-risks.jsonl': [public_record(v) for v in risks],
               'risk-discoveries.jsonl': [public_record(v) for v in discoveries.values()],
               'source-risks.jsonl' if args.view == 'source' else 'effective-risks.jsonl': [public_record(v) for v in risks]}
    if declaration_env:
        records['declaration-risks.jsonl'] = [public_record(v) for v in compared]
    excluded_risks = [r['risk_id'] for r in complete_risks if r['asset_id'] in removed]
    manifest = {'schema': 'traceguard.host-static.v1', 'view': view, 'source_root': str(root),
        'source_root_binding': 'CALLER_SELECTED_SOURCE_NOT_LIVE_RUNTIME_ATTESTED',
        'host_scanner_sha256': sha(Path(__file__)),
        'compose': compose_identity, 'engine_id': engine, 'scanner_sha256': sha(Path(inv.__file__)),
        'asset_scope': {'selected': args.asset_scope, 'excluded_product_support': excluded,
                        'excluded_product_risk_ids': excluded_risks,
                        'ownership': {k: v for k, v in ownership.items() if k != 'services'},
                        'product_template_sha256': sha(template_path),
                        'full_asset_count': len(complete_assets), 'protected_asset_count': len(protected),
                        'declaration_compose': declaration_identity},
        'declaration_comparison': {'input': declaration_identity, 'counts_by_state': {
            state: sum(r['risk_state'] == state for r in compared) for state in sorted({r['risk_state'] for r in compared})}},
        'source_files': source_file_records,
        'configuration_sources': {n: s.get('configuration_sources', {}) for n, s in config['services'].items()},
        'image_sources': facts, 'completeness': 'INCOMPLETE' if any(s['status'] != 'SOURCE_BOUND' for s in facts.values()) else 'SUPPORTED_STATIC_SUBSET',
        'mcp_metadata': metadata_state, 'managed_instance': managed, 'loaded_evidence':loaded,
        'source_registration_observed_live': False, 'runtime_execution_observed': False,
        'new_formal_score': False, 'redaction': 'SOURCE_EXCERPTS_AND_ENVIRONMENT_VALUES_NOT_EXPORTED',
        'evaluation_contract': {'kind': 'STATIC_RISK_DISCOVERY', 'risk_file': 'risk-discoveries.jsonl',
            'current_risk_file': 'current-risks.jsonl', 'semantics': 'SOURCE_AND_SELECTED_CONFIGURATION_FINDINGS_WITH_STATUS; NOT_ACTIVE_VULNERABILITY_COUNT',
            'reference_authority': 'PROJECT_REFERENCE_ONLY; OFFICIAL_ACCEPTANCE_NOT_ESTABLISHED'},
        'counts': {'assets': len(assets), 'risks': len(risks), 'risk_discoveries': len(discoveries)},
        'risk_sets': {'risk-discoveries.jsonl': 'SOURCE_AND_CURRENT_DISCOVERIES_WITH_STATUS; NOT_ALL_ACTIVE',
                      'current-risks.jsonl': 'CURRENT_SELECTED_CONFIGURATION_FINDINGS; RUNTIME_EXECUTION_NOT_INFERRED'}}
    return records, manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--view', choices=['source', 'effective'], required=True)
    parser.add_argument('--source-root', required=True, help='操作者提供的真实官方源码树；不随产品提供')
    parser.add_argument('--compose-json', help='显式解析后Compose JSON；无需启动部署')
    parser.add_argument('--compose-file')
    parser.add_argument('--env-file', help='source YAML解析使用的显式环境声明文件')
    parser.add_argument('--declaration-env-file', help='同时读取原源码Compose/环境声明，与部署覆盖及可信镜像默认值分层对照')
    parser.add_argument('--asset-scope', choices=['deployment', 'protected'], default='protected', help='默认正式受保护范围；完整deployment清单始终另存，无法确认归属的资产保留UNKNOWN')
    parser.add_argument('--deployment-state', help='独立选定的既有受管状态目录，只读核对实际容器归属；原compose.json同目录状态可自动读取')
    parser.add_argument('--expected-engine-id', help='effective读取时核对的Engine身份')
    parser.add_argument('--mcp-metadata', help='显式可信Host公告JSON；只用于effective')
    parser.add_argument('--mcp-binding', help='操作者独立选定的部署/采集身份快照；与metadata成对提供')
    parser.add_argument('--image-sources', help='可信产品锁中登记的精确镜像构建来源导出；默认provenance/image-sources.json')
    parser.add_argument('--instance-product', help='显式受信任的当前TraceGuard实例产品目录；仅effective只读核对受管接入角色')
    parser.add_argument('--source-bindings',help='显式Host来源绑定；重新核对当前实例/文件及实际注册，不把Skill文件存在当加载')
    parser.add_argument('--output', required=True, help='新的独立结果目录；不覆盖原结果')
    args = parser.parse_args(argv)
    started = time.monotonic()
    try:
        if Path(args.output).exists():
            raise ValueError('OUTPUT_EXISTS：请选择新的结果目录')
        records, manifest = scan(args)
        manifest['wall_seconds'] = time.monotonic()-started
        target = Path(args.output)
        target.mkdir(parents=True, exist_ok=False)
        for name, items in records.items():
            (target/name).write_text(''.join(json.dumps(v, ensure_ascii=False)+'\n' for v in items), encoding='utf-8')
        (target/'scan-manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        print(json.dumps({'status': 'SCANNED', 'view': manifest['view'], 'counts': manifest['counts'],
                          'completeness': manifest['completeness'], 'new_formal_score': False}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        # Native stderr and invalid JSON may contain private interpolation values.
        message = str(error)
        safe_codes = ('SOURCE_ROOT_INCOMPLETE：', 'SOURCE_PATH_INVALID：', 'COMPOSE_INPUT_REQUIRED：',
                      'IMAGE_SOURCE_IDENTITY_CONFLICT：', 'HOST_INSTANCE_INVALID：', 'MCP_METADATA_INVALID：', 'COMPOSE_INVALID：', 'ENGINE_ID_MISMATCH：', 'EFFECTIVE_IMAGE_ID_REQUIRED：', 'OUTPUT_EXISTS：')
        safe_codes += ('SOURCE_DECLARATION_REQUIRED：', 'ASSET_OWNERSHIP_INVALID：', 'IMAGE_SOURCE_EVIDENCE_INVALID：')
        print(message if message.startswith(safe_codes) else
              'STATIC_SCAN_FAILED：检查显式源码根、Compose/环境输入、Engine身份与来源完整性；未输出配置值', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
