"""Public summary errors without provider credentials or request content."""


class IncompleteSummaryError(RuntimeError):
    pass


def summary_error(exc, model):
    """Return a stable API error, using only status/type information publicly."""
    status = getattr(exc, 'status_code', None)
    if status is None:
        status = getattr(getattr(exc, 'response', None), 'status_code', None)
    body = getattr(exc, 'body', None)
    if status is None and isinstance(body, dict):
        error = body.get('error', body)
        if isinstance(error, dict):
            status = error.get('code')
    try:
        status = int(status) if status is not None else None
    except (ValueError, TypeError):
        status = None

    code, http_status = 'summary_failed', 500
    reason = 'An unexpected application error prevented the summary. Contact the administrator.'
    if isinstance(exc, IncompleteSummaryError):
        code, http_status = 'incomplete_summary', 502
        reason = 'The model reached its output limit or returned no summary. Try a smaller mailbox or another model.'
    elif status == 404:
        code, http_status = 'model_unavailable', 503
        reason = 'The provider could not find this model or an available provider for it. It may have been retired or become unavailable. Select another model in Settings.'
    elif status == 429:
        code, http_status = 'provider_rate_limited', 429
        reason = 'The model provider has reached a rate, usage or capacity limit. Try again later or select another model. This is separate from your Webmail daily limit.'
    elif status == 402:
        code, http_status = 'provider_credits_exhausted', 503
        reason = 'The model provider reports insufficient credits or a spending limit. Contact the administrator.'
    elif status in (401, 403):
        code, http_status = 'provider_access_denied', 502
        reason = 'The model provider denied access. Its credentials or permissions need attention from the administrator.'
    elif status in (408, 504) or isinstance(exc, TimeoutError) or 'timeout' in type(exc).__name__.lower():
        code, http_status = 'provider_timeout', 504
        reason = 'The model provider timed out. Try again later or select another model.'
    elif status is not None and status >= 500:
        code, http_status = 'provider_unavailable', 503
        reason = 'The model provider reported a service or capacity error. Try again later or select another model.'
    elif status is not None:
        code, http_status = 'provider_request_rejected', 502
        reason = 'The model provider rejected the request. Try a smaller mailbox or another model; contact the administrator if it persists.'
    elif isinstance(exc, ConnectionError) or 'connection' in type(exc).__name__.lower():
        code, http_status = 'provider_connection_failed', 502
        reason = 'Webmail could not connect to the model provider. Try again later or contact the administrator.'
    payload = {'error': code, 'message': f'No summary was generated for {model}. {reason}', 'model': model}
    if status is not None:
        payload['provider_status'] = status
    return payload, http_status
