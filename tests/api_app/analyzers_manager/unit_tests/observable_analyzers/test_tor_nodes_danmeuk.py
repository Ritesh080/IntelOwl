from unittest.mock import MagicMock, patch

import requests

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.observable_analyzers.tor_nodes_danmeuk import (
    TorNodesDanMeUK,
)
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)


class TorNodesDanMeUKTestCase(BaseAnalyzerTest):
    analyzer_class = TorNodesDanMeUK

    @staticmethod
    def get_mocked_response():
        return [
            patch(
                "api_app.analyzers_manager.observable_analyzers.tor_nodes_danmeuk.TorDanMeUKNode.objects",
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
        analyzer = self._setup_analyzer(MagicMock(), "ip", "185.220.101.1")

        for get_kwargs in (
            {"return_value": forbidden_resp},
            {"side_effect": requests.ConnectionError("connection failed")},
        ):
            with (
                self.subTest(get_kwargs=get_kwargs),
                patch(
                    "api_app.analyzers_manager.observable_analyzers.tor_nodes_danmeuk.TorDanMeUKNode.objects",
                    **{"exists.return_value": False},
                ),
                patch("requests.get", **get_kwargs),
                self.assertRaises(AnalyzerRunException),
            ):
                analyzer.run()
