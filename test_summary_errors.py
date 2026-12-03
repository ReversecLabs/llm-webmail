import unittest
from summary_errors import summary_error


class SummaryErrorTests(unittest.TestCase):
    def test_network_errors(self):
        for exc, code, status in [(TimeoutError(), 'provider_timeout', 504), (ConnectionError(), 'provider_connection_failed', 502)]:
            with self.subTest(code=code):
                payload, actual = summary_error(exc, 'Example model')
                self.assertEqual((payload['error'], actual), (code, status))

    def test_wrapped_provider_status(self):
        exc = RuntimeError('private provider details')
        exc.body = {'error': {'code': 404}}
        payload, status = summary_error(exc, 'Example model')
        self.assertEqual((payload['error'], status), ('model_unavailable', 503))
        self.assertNotIn('private provider details', str(payload))

    def test_invalid_provider_status_is_unknown_not_a_guessed_cause(self):
        exc = RuntimeError('private provider details')
        exc.status_code = 'unknown'
        payload, status = summary_error(exc, 'Example model')
        self.assertEqual((payload['error'], status), ('summary_failed', 500))
