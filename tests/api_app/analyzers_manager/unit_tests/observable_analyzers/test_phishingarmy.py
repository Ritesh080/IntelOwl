from unittest.mock import MagicMock, patch

import requests

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.phishing_army import PhishingArmy
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)


class PhishingArmyTestCase(BaseAnalyzerTest):
    analyzer_class = PhishingArmy

    @staticmethod
    def get_mocked_response():
        return [
            patch(
                "api_app.analyzers_manager.observable_analyzers.phishing_army.PhishingArmyDomain.objects",
                **{
                    "exists.return_value": True,
                    "filter.return_value": MagicMock(exists=MagicMock(return_value=True)),
                    "all.return_value": MagicMock(delete=MagicMock()),
                    "bulk_create.return_value": [],
                },
            ),
        ]

    def test_run_raises_when_feed_update_fails(self):
        forbidden_resp = requests.Response()
        forbidden_resp.status_code = 403
        analyzer = self._setup_analyzer(MagicMock(), "domain", "example.com")

        for get_kwargs in (
            {"return_value": forbidden_resp},
            {"side_effect": requests.ConnectionError("connection failed")},
        ):
            with (
                self.subTest(get_kwargs=get_kwargs),
                patch(
                    "api_app.analyzers_manager.observable_analyzers.phishing_army.PhishingArmyDomain.objects",
                    **{"exists.return_value": False},
                ),
                patch("requests.get", **get_kwargs),
                self.assertRaises(AnalyzerRunException),
            ):
                analyzer.run()
