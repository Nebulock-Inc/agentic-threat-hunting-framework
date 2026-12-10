"""Wazuh indexer (OpenSearch) REST API client for ATHF.

This module provides direct Wazuh indexer integration using HTTP Basic auth.
It mirrors ``athf.core.splunk_client`` so the same hunt-execution workflow works
against a Wazuh deployment.

The Wazuh indexer is an OpenSearch distribution, so queries use the OpenSearch
query DSL and ``query_string`` (Lucene) syntax. Create a dedicated read-only
indexer user and grant it read access only to the alert and archive indices
(principle of least privilege); see ``integrations/quickstart/wazuh.md``.
"""

import os
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from requests.auth import HTTPBasicAuth
from urllib3.util.retry import Retry

# Triggered rules land in wazuh-alerts-*; every decoded event (when archiving is
# enabled) lands in wazuh-archives-*. Hunts often need the archives, not just alerts.
DEFAULT_INDEX = "wazuh-alerts-*"


class WazuhClient:
    """Client for Wazuh indexer (OpenSearch) REST API operations.

    Args:
        host: Wazuh indexer host (e.g., "wazuh.example.com" or
            "https://wazuh.example.com:9200")
        user: Indexer username (use a read-only account)
        password: Indexer password
        verify_ssl: Whether to verify SSL certificates (default: True)
        timeout: Request timeout in seconds (default: 30)

    Example:
        >>> client = WazuhClient(host="wazuh.example.com", user="hunt-ro", password="...")
        >>> results = client.search("rule.level:>=12", max_count=10)
        >>> for event in results:
        ...     print(event)
    """

    def __init__(self, host: str, user: str, password: str, verify_ssl: bool = True, timeout: int = 30):
        # Normalize host URL
        if not host.startswith(("http://", "https://")):
            host = f"https://{host}"
        # Add default indexer port if none was specified
        if ":9200" not in host and not host.rstrip("/").endswith(":9200"):
            host = host.rstrip("/") + ":9200"

        self.base_url = host.rstrip("/")
        self.user = user
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        # Create session with retry logic
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(user, password)
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        # Set default headers
        self.session.headers.update({"Content-Type": "application/json"})

    def _request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        json_response: bool = True,
    ) -> Any:
        """Make an HTTP request to the Wazuh indexer API.

        Args:
            method: HTTP method (GET, POST)
            endpoint: API endpoint path (e.g., "/_cat/indices")
            params: Query parameters
            json_body: JSON body for POST requests
            json_response: Whether to parse the JSON response

        Returns:
            Response data (parsed JSON or raw response)

        Raises:
            requests.HTTPError: If the request fails
        """
        url = urljoin(self.base_url, endpoint)

        response = self.session.request(
            method=method, url=url, params=params, json=json_body, verify=self.verify_ssl, timeout=self.timeout
        )

        response.raise_for_status()

        if json_response:
            return response.json()
        return response

    def test_connection(self) -> Dict[str, Any]:
        """Test connection and authentication to the Wazuh indexer.

        Returns:
            Dict with cluster/version info if successful

        Raises:
            requests.HTTPError: If authentication fails
        """
        return self._request("GET", "/")  # type: ignore[no-any-return]

    def get_indexes(self) -> List[str]:
        """List available indices.

        Returns:
            List of index names
        """
        response = self._request("GET", "/_cat/indices", params={"format": "json", "h": "index"})
        return [entry["index"] for entry in response if "index" in entry]

    def search(
        self,
        query: str,
        index: str = DEFAULT_INDEX,
        earliest_time: str = "now-24h",
        latest_time: str = "now",
        max_count: int = 100,
    ) -> List[Dict[str, Any]]:
        """Execute a search query against the Wazuh indexer.

        Args:
            query: ``query_string`` (Lucene) query, e.g. 'rule.level:>=12'.
                An empty string matches everything in the time range.
            index: Index or index pattern to search (default: wazuh-alerts-*)
            earliest_time: Start of the range, OpenSearch date math (e.g. "now-24h")
            latest_time: End of the range (e.g. "now")
            max_count: Maximum number of results to return

        Returns:
            List of result documents (each ``_source`` plus ``_id``/``_index``)

        Example:
            >>> results = client.search(
            ...     'rule.groups:authentication_failed',
            ...     index="wazuh-alerts-*",
            ...     earliest_time="now-1h",
            ...     max_count=50,
            ... )
        """
        must: List[Dict[str, Any]] = []
        if query and query.strip():
            must.append({"query_string": {"query": query}})
        else:
            must.append({"match_all": {}})
        must.append({"range": {"@timestamp": {"gte": earliest_time, "lte": latest_time}}})

        body = {
            "size": max_count,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"must": must}},
        }

        response = self._request("POST", f"/{index}/_search", json_body=body)

        results = []
        for hit in response.get("hits", {}).get("hits", []):
            source = dict(hit.get("_source", {}))
            source.setdefault("_id", hit.get("_id"))
            source.setdefault("_index", hit.get("_index"))
            results.append(source)

        return results

    def count(
        self,
        query: str,
        index: str = DEFAULT_INDEX,
        earliest_time: str = "now-24h",
        latest_time: str = "now",
    ) -> int:
        """Count documents matching a query in a time range.

        Args:
            query: ``query_string`` (Lucene) query. Empty matches everything.
            index: Index or index pattern (default: wazuh-alerts-*)
            earliest_time: Start of the range (OpenSearch date math)
            latest_time: End of the range

        Returns:
            Number of matching documents
        """
        must: List[Dict[str, Any]] = []
        if query and query.strip():
            must.append({"query_string": {"query": query}})
        else:
            must.append({"match_all": {}})
        must.append({"range": {"@timestamp": {"gte": earliest_time, "lte": latest_time}}})

        body = {"query": {"bool": {"must": must}}}
        response = self._request("POST", f"/{index}/_count", json_body=body)
        return int(response.get("count", 0))


def create_client_from_env() -> WazuhClient:
    """Create a Wazuh client from environment variables.

    Environment variables:
        WAZUH_HOST: Wazuh indexer host
        WAZUH_USER: Indexer username (read-only account recommended)
        WAZUH_PASSWORD: Indexer password
        WAZUH_VERIFY_SSL: Whether to verify SSL (default: true)

    Returns:
        Configured WazuhClient instance

    Raises:
        ValueError: If required environment variables are missing
    """
    host = os.getenv("WAZUH_HOST")
    user = os.getenv("WAZUH_USER")
    password = os.getenv("WAZUH_PASSWORD")

    if not host:
        raise ValueError("WAZUH_HOST environment variable is required")
    if not user:
        raise ValueError("WAZUH_USER environment variable is required")
    if not password:
        raise ValueError("WAZUH_PASSWORD environment variable is required")

    verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "true").lower() in ("true", "1", "yes")

    return WazuhClient(host=host, user=user, password=password, verify_ssl=verify_ssl)
