from unittest.mock import MagicMock, patch

import requests

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.mnemonic_pdns import (
    MnemonicPassiveDNS,
)
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class MnemonicPassiveDNSTestCase(BaseAnalyzerTest):
    analyzer_class = MnemonicPassiveDNS

    @staticmethod
    def get_mocked_response():
        # This covers both JSON and COF response modes
        json_response = {
            "passive_dns": [
                {
                    "rrtype": "A",
                    "rdata": "1.2.3.4",
                    "time_first": "2023-01-01T00:00:00Z",
                    "time_last": "2023-01-02T00:00:00Z",
                }
            ]
        }

        cof_response = (
            '{"rrtype": "A", "rdata": "1.2.3.4", "time_first": "2023-01-01", "time_last": "2023-01-02"}\n'
            '{"rrtype": "A", "rdata": "5.6.7.8", "time_first": "2023-02-01", "time_last": "2023-02-02"}'
        )

        def side_effect(url, params=None, timeout=None):
            if "cof" in url:
                return MockUpResponse(cof_response, 200)
            return MockUpResponse(json_response, 200)

        return patch("requests.get", side_effect=side_effect)

    @classmethod
    def get_extra_config(cls) -> dict:
        return {"cof_format": False, "limit": 100}

    def test_request_exception_raises_analyzer_run_exception(self):
        analyzer = self._setup_analyzer(MagicMock(), "ip", "20.190.144.170")
        with (
            patch("requests.get", side_effect=requests.ConnectionError("connection failed")),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()

    def test_invalid_json_raises_analyzer_run_exception(self):
        analyzer = self._setup_analyzer(MagicMock(), "ip", "20.190.144.170")
        analyzer.cof_format = True
        bad_response = MagicMock()
        bad_response.text = "not-json"
        bad_response.raise_for_status.return_value = None
        with (
            patch("requests.get", return_value=bad_response),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()
