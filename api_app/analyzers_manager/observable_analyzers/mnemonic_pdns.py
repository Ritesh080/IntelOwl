# This file is a part of IntelOwl https://github.com/intelowlproject/IntelOwl
# See the file 'LICENSE' for copying permission.

import json

import requests

from api_app.analyzers_manager import classes
from api_app.analyzers_manager.exceptions import AnalyzerRunException


class MnemonicPassiveDNS(classes.ObservableAnalyzer):
    url: str = "https://api.mnemonic.no/pdns/v3/"

    cof_format: bool
    limit: int

    @classmethod
    def update(cls) -> bool:
        pass

    def run(self):
        url = f"{self.url}cof/" if self.cof_format else self.url
        try:
            response = requests.get(
                url + self.observable_name,
                params={"limit": self.limit},
                timeout=30,
            )
            response.raise_for_status()
        except requests.RequestException as e:
            raise AnalyzerRunException(f"Mnemonic PassiveDNS request failed: {e}") from e

        try:
            if self.cof_format:
                result = [json.loads(line) for line in response.text.splitlines() if line.strip()]
            else:
                result = response.json()
        except ValueError as e:
            raise AnalyzerRunException(f"Mnemonic PassiveDNS returned invalid JSON: {e}") from e

        return result
