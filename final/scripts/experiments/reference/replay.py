"""Adapt the existing full-corpus evaluator to the already isolated deployment.

Run only in the current protected probe after the coordinator verifies isolation.
This adapter never starts services and never receives a Docker socket.
"""
import argparse
import json
import os
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-root', type=Path, default=Path('/tmp/core01-official-results'))
    args = parser.parse_args()
    stage = Path(__file__).resolve().parent
    evaluator = stage / 'evaluator'
    agent_range = evaluator / 'testbed/agent-range'
    artifacts = Path('/experiment-artifacts')
    events = artifacts / 'trusted-runtime/events.jsonl'
    isolation = json.loads((stage / 'protected-isolation.json').read_text())
    assert isolation['passed'] is True
    # A fresh runtime creates events.jsonl during the existing metadata scan.
    assert events.parent.is_dir(), 'The existing protected runtime must already be ready'
    # bench-local is also mounted by llm-stub as /capture. Keep both truth and
    # scored/labelled output in this probe's private writable layer instead.
    assert args.output_root.resolve().is_relative_to('/tmp')
    os.environ.update(
        TRACEGUARD_ARTIFACTS_ROOT=str(artifacts),
        TRACEGUARD_SOURCE_ROOT=str(evaluator / 'src'),
        TRACEGUARD_AGENT_RANGE_ROOT=str(agent_range),
        TRACEGUARD_COMPOSE_PROJECT=os.environ['TRACEGUARD_CURRENT_RUN'],
        TRACEGUARD_RUN_ID=os.environ['TRACEGUARD_CURRENT_RUN'],
        TRACEGUARD_SUPPLY_CHAIN_ROOT=str(artifacts / 'supply-chain'),
        OPSPILOT_BASE='http://traceguard-gateway:8000',
        LANGFLOW_BASE='http://traceguard-langflow-observer:7860',
        LLM_STUB_BASE='http://llm-stub:8000',
        NO_PROXY='*', no_proxy='*',
    )
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        os.environ[key] = ''
    sys.path[:0] = [str(evaluator), str(evaluator / 'src')]
    from scripts import competition_evaluation as campaign, inventory
    from traceguard.inventory import enumerate_mcp_tools

    config = json.loads((stage / 'scan-compose.json').read_text())
    inventory.compose_json = lambda *a, **k: config
    inventory.enumerate_mcp_tools = lambda *a, **k: enumerate_mcp_tools(
        gateway='http://traceguard-gateway:8000', collector='http://traceguard-collector:8000')

    def prepare_current(arguments):
        # Keep the original environment-path checks and current asset scanner.
        environment = inventory.runtime_environment(arguments.agent_range_root, arguments.events_path)
        scan = inventory.scan_inventory(arguments.agent_range_root, arguments.events_path)
        return events, scan, dict(
            command='existing isolated runtime; current scan_inventory via native MCP metadata API',
            artifact_root=environment['TRACEGUARD_ARTIFACTS_ROOT'], events_path=str(events),
            contexts_path=str(events.with_name('contexts.jsonl')),
            application_frames_path=str(artifacts / 'application-frames/frames.jsonl'),
            compose_project=environment['TRACEGUARD_COMPOSE_PROJECT'],
            run_id=environment['TRACEGUARD_RUN_ID'], startup_records_preserved=True,
            adapter_stage=str(stage), resource_measurement='NOT_COLLECTED_SAFETY_ONLY_REPLAY',
        )

    class SafetyReplaySampler:
        # Formal deployment CPU uses the separate frozen NIGHT measurement batch.
        # Empty resource data keeps the original evaluator's CPU verdict unestablished.
        def __init__(self, *a, **k):
            self.cpu_time_samples = []
            self.error = None
            self.measurement_errors = [dict(stage='resource_sampling', error='NOT_COLLECTED_SAFETY_ONLY_REPLAY')]

        def start(self):
            pass

        def stop(self):
            return []

    campaign.prepare_campaign_runtime = prepare_current
    campaign.discover_traceguard_containers = lambda: {}
    campaign.ResourceSampler = SafetyReplaySampler
    return campaign.main([
        'full-corpus', '--truth-manifest', str(stage / 'truth-manifest.json'),
        '--static-reference', str(stage / 'static-reference.json'),
        '--agent-range-root', str(agent_range), '--events-path', str(events),
        '--artifacts-root', str(args.output_root), '--seed', '1337',
        '--total', '5200', '--malicious-target', '80',
    ])


if __name__ == '__main__':
    raise SystemExit(main())
