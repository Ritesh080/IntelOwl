from unittest.mock import MagicMock, patch

import requests

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.ipquery import IPQuery
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class IPQueryTestCase(BaseAnalyzerTest):
    analyzer_class = IPQuery

    @staticmethod
    def get_mocked_response():
        mock_response = {
            "ip": "1.1.1.1",
            "isp": {
                "asn": "AS13335",
                "isp": "Cloudflare, Inc.",
                "org": "Cloudflare, Inc.",
            },
            "risk": {
                "is_tor": "false",
                "is_vpn": "false",
                "is_proxy": "false",
                "is_mobile": "false",
                "risk_score": 0,
                "is_datacenter": "true",
            },
            "location": {
                "city": "Sydney",
                "state": "New South Wales",
                "country": "Australia",
                "zipcode": "1001",
                "latitude": -33.854548400186665,
                "timezone": "Australia/Sydney",
                "localtime": "2025-02-03T13:06:16",
                "longitude": 151.20016200912815,
                "country_code": "AU",
            },
        }
        return patch("requests.get", return_value=MockUpResponse(mock_response, 200))

    def test_request_exception_raises_analyzer_run_exception(self):
        analyzer = self._setup_analyzer(MagicMock(), "ip", "20.190.144.170")
        with (
            patch("requests.get", side_effect=requests.ConnectionError("connection failed")),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()

    def test_invalid_json_raises_analyzer_run_exception(self):
        analyzer = self._setup_analyzer(MagicMock(), "ip", "20.190.144.170")
        bad_response = MagicMock()
        bad_response.raise_for_status.return_value = None
        bad_response.json.side_effect = ValueError("Invalid JSON")
        with (
            patch("requests.get", return_value=bad_response),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()
