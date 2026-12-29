"""Host-owned serial model transport; one total Linux/main-thread deadline."""
import httpx
from contextlib import closing
import math
import os
import re
import signal
import ssl

from traceguard.semantic_observer import (
    ObserverError, ProviderError, SYSTEM_PROMPT, USAGE_FIELDS, compact,
    strict_json, validate_input,
)


TIMEOUT_SECONDS = 30
ENDPOINT = "https://api.deepseek.com/chat/completions"
MAX_RESPONSE_BYTES = 131072


def messages(input_obj):
    return [{'role': 'system', 'content': SYSTEM_PROMPT},
            {'role': 'user', 'content': compact(input_obj)}]


def _deadline(_signum, _frame):
    raise TimeoutError('deadline_exceeded')


def _billing_fields(value, path=''):
    """Keep numeric billing facts, never provider messages or error bodies."""
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', key):
                continue
            name = f'{path}.{key}' if path else key
            if any(word in key.lower() for word in ('price', 'cost', 'billing', 'charge')):
                number = item if type(item) in (int, float) and math.isfinite(item) else None
                found.append(dict(path=name, value=number))
            elif key not in ('choices', 'reasoning_content'):
                found.extend(_billing_fields(item, name))
    return found


class CompletionClient:
    """Owned by one serial host/responder, with at most one pooled connection."""

    def __init__(self, *, tls_context=None):
        self.tls_context = tls_context
        self._client = None
        self._configuration = None
        self._closed = False

    def _discard(self):
        client, self._client = self._client, None
        self._configuration = None
        if client is not None:
            client.close()

    def close(self):
        self._closed = True
        self._discard()

    def client(self, proxy):
        if self._closed:
            raise OSError('transport_closed')
        configuration = (ENDPOINT, proxy.geturl() if proxy is not None else None, self.tls_context)
        if configuration != self._configuration:
            self._discard()
            # Same verified system trust as the previous HTTPSConnection.
            transport = httpx.HTTPTransport(
                verify=self.tls_context or ssl.create_default_context(),
                proxy=configuration[1], trust_env=False, retries=0,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=1,
                                    keepalive_expiry=5.0))
            self._client = httpx.Client(transport=transport, trust_env=False,
                                       follow_redirects=False, timeout=TIMEOUT_SECONDS)
            self._configuration = configuration
        return self._client


def post_completion(payload, metadata, *, proxy=None, measure=False, client=None):
    """One fixed-provider POST; validation and call reservation belong to caller.

    Without a host client this retains one-shot ownership. The normal responder
    passes its client, whose pool lives across different task calls.
    """
    body = compact(payload).encode('utf-8')
    metadata.update(http_status=None, billing_fields=[], connection_reused=None)
    owner = client if client is not None else CompletionClient()
    previous = signal.signal(signal.SIGALRM, _deadline)
    span = None
    connection_started = False
    post_submitted = False
    sending_post = False
    try:
        signal.setitimer(signal.ITIMER_REAL, TIMEOUT_SECONDS)
        if measure:
            from traceguard.evaluation.sampling import start_measurement, mark_measurement
            errors = metadata.setdefault('measurement_errors', [])
            span = start_measurement('model_post', errors)

        def trace(event, info):
            nonlocal connection_started, post_submitted, sending_post
            if event == 'connection.connect_tcp.started':
                connection_started = True
                if measure:
                    mark_measurement(span, 'connect_start', errors)
            elif event in ('connection.start_tls.complete', 'proxy.start_tls.complete'):
                if measure:
                    mark_measurement(span, 'connected', errors)
            elif event == 'http11.send_request_headers.started':
                sending_post = info['request'].method == b'POST'
            elif event == 'http11.send_request_body.complete' and sending_post:
                post_submitted = True
                if measure:
                    mark_measurement(span, 'request_submitted', errors)

        http = owner.client(proxy)
        # A direct Request excludes shared Client defaults/cookies/auth. Identity
        # is request-local; raw bytes bypass library JSON serialization.
        request = httpx.Request('POST', ENDPOINT, content=body, headers={
            'Content-Type': 'application/json', 'Accept-Encoding': 'identity',
            'Authorization': 'Bearer ' + os.environ['DEEPSEEK_API_KEY'],
        }, extensions={'trace': trace, 'timeout': httpx.Timeout(TIMEOUT_SECONDS).as_dict()})
        response = http.send(request, stream=True, auth=None, follow_redirects=False)
        metadata['connection_reused'] = not connection_started if post_submitted else None
        with closing(response):
            if measure:
                mark_measurement(span, 'response_headers', errors)
            metadata['http_status'] = response.status_code
            if not 200 <= response.status_code < 300:
                raise ProviderError('http_error')
            raw = bytearray()
            for chunk in response.iter_raw():
                raw.extend(chunk[:MAX_RESPONSE_BYTES + 1 - len(raw)])
                if len(raw) > MAX_RESPONSE_BYTES:
                    owner._discard()
                    return {}
            if measure:
                mark_measurement(span, 'body_read', errors)
        try:
            try:
                envelope = strict_json(raw.decode('utf-8'))
            except (ObserverError, UnicodeError):
                return {}
            if not isinstance(envelope, dict):
                return {}
            metadata['billing_fields'] = _billing_fields(envelope)
            metadata['provider_response_id'] = envelope.get('id')
            # Raw content is unchanged. Drop reasoning and unrelated provider
            # fields before handing the minimal envelope to the caller's validator.
            choices = envelope.get('choices')
            if isinstance(choices, list):
                filtered = []
                for choice in choices:
                    if not isinstance(choice, dict):
                        filtered.append(None)
                        continue
                    message = choice.get('message')
                    if isinstance(message, dict):
                        message = {key: message[key] for key in ('content', 'tool_calls', 'function_call') if key in message}
                    filtered.append(dict(finish_reason=choice.get('finish_reason'), message=message))
                choices = filtered
            usage = envelope.get('usage')
            usage = {key: usage[key] for key in USAGE_FIELDS.values() if key in usage} if isinstance(usage, dict) else None
            return dict(model=envelope.get('model'), usage=usage, choices=choices)
        finally:
            if measure:
                mark_measurement(span, 'envelope_decoded', errors)
    except (TimeoutError, httpx.TimeoutException):
        owner._discard()
        raise TimeoutError('deadline_exceeded') from None
    except (OSError, httpx.HTTPError):
        owner._discard()
        raise OSError('transport_error') from None
    except BaseException:
        # Cancellation, interruption and partially consumed non-2xx bodies must
        # never leave a connection available for the following request.
        owner._discard()
        raise
    finally:
        metadata["post_submitted"] = post_submitted
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if owner._client is not None:
            owner._client.cookies.clear()
        if client is None:
            owner.close()
        if measure:
            from traceguard.evaluation.sampling import end_measurement
            metadata['transport_span'] = end_measurement(span, None,
                metadata.setdefault('measurement_errors', []),
                http_status=metadata.get('http_status'),
                connection_reused=metadata.get('connection_reused'))


class DeepSeekResponder:
    def __init__(self):
        self.api_calls = 0
        self.metadata = {}
        self.client = CompletionClient()

    def close(self):
        self.client.close()

    def __call__(self, input_obj):
        validate_input(input_obj)
        self.metadata = {}
        self.api_calls += 1
        return post_completion(dict(model='deepseek-flash', thinking={'type': 'disabled'},
            response_format={'type': 'json_object'}, stream=False, temperature=0,
            max_tokens=768, messages=messages(input_obj)), self.metadata, client=self.client)
