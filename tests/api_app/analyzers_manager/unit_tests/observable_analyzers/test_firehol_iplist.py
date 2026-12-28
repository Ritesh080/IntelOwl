import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests
from django.utils import timezone

from api_app.analyzers_manager.exceptions import AnalyzerRunException
from api_app.analyzers_manager.models import FireholIPEntry
from api_app.analyzers_manager.observable_analyzers.firehol_iplist import FireHol_IPList
from tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class import (
    BaseAnalyzerTest,
)
from tests.mock_utils import MockUpResponse


class FireHolIPListTestCase(BaseAnalyzerTest):
    analyzer_class = FireHol_IPList

    @classmethod
    def get_extra_config(cls):
        return {"list_names": ["example.ipset"]}

    @staticmethod
    def get_mocked_response():
        # Simulates downloading an IP list with the target IP inside
        text_data = "# comment line\n0.0.0.0/8\n3.90.198.217\n5.0.0.0/8\n"
        return patch(
            "requests.get",
            return_value=MockUpResponse(
                json_data={},
                status_code=200,
                text=text_data,
                content=text_data.encode(),
            ),
        )

    def test_update_populates_db(self):
        with self.get_mocked_response():
            updated = FireHol_IPList.update("example.ipset")
        self.assertIs(updated, True)
        self.assertTrue(FireholIPEntry.objects.filter(list_name="example.ipset").exists())
        self.assertEqual(FireholIPEntry.objects.filter(list_name="example.ipset").count(), 3)

    def test_update_returns_false_on_download_or_empty_feed(self):
        forbidden_resp = requests.Response()
        forbidden_resp.status_code = 403
        empty_resp = MockUpResponse(
            json_data={},
            status_code=200,
            text="# comment only\n",
            content=b"# comment only\n",
        )

        for get_kwargs in (
            {"return_value": forbidden_resp},
            {"side_effect": requests.ConnectionError("connection failed")},
            {"return_value": empty_resp},
        ):
            with self.subTest(get_kwargs=get_kwargs), patch("requests.get", **get_kwargs):
                self.assertIs(FireHol_IPList.update("example.ipset"), False)

    def test_run_raises_when_empty_list_update_fails(self):
        forbidden_resp = requests.Response()
        forbidden_resp.status_code = 403
        analyzer = self._setup_analyzer(MagicMock(), "ip", "8.8.8.8")

        mock_qs = MagicMock()
        mock_qs.first.return_value = None

        with (
            patch(
                "api_app.analyzers_manager.observable_analyzers.firehol_iplist.FireholIPEntry.objects",
                **{"filter.return_value": mock_qs},
            ),
            patch("requests.get", return_value=forbidden_resp),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()

    def test_run_raises_when_stale_list_update_fails(self):
        forbidden_resp = requests.Response()
        forbidden_resp.status_code = 403
        analyzer = self._setup_analyzer(MagicMock(), "ip", "8.8.8.8")

        stale_entry = SimpleNamespace(updated_at=timezone.now() - datetime.timedelta(days=2))
        mock_qs = MagicMock()
        mock_qs.first.return_value = stale_entry

        with (
            patch(
                "api_app.analyzers_manager.observable_analyzers.firehol_iplist.FireholIPEntry.objects",
                **{"filter.return_value": mock_qs},
            ),
            patch("requests.get", return_value=forbidden_resp),
            self.assertRaises(AnalyzerRunException),
        ):
            analyzer.run()

    def test_update_without_list_name_aggregates_results(self):
        ok_resp = MockUpResponse(
            json_data={},
            status_code=200,
            text="1.2.3.0/24\n",
            content=b"1.2.3.0/24\n",
        )
        forbidden_resp = requests.Response()
        forbidden_resp.status_code = 403

        with (
            patch(
                "api_app.analyzers_manager.observable_analyzers.firehol_iplist.FireholIPEntry",
            ) as mock_model,
            patch(
                "api_app.analyzers_manager.observable_analyzers.firehol_iplist.transaction.atomic",
            ),
        ):
            mock_model.objects.values_list.return_value = ["a.ipset", "b.netset"]

            with patch("requests.get", side_effect=[ok_resp, ok_resp]):
                self.assertIs(FireHol_IPList.update(), True)

            with patch("requests.get", side_effect=[forbidden_resp, ok_resp]) as mock_get:
                self.assertIs(FireHol_IPList.update(), False)
                self.assertEqual(mock_get.call_count, 2)
