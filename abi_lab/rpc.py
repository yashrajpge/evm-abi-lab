"""A minimal JSON-RPC client for reading Ethereum chain data.

No dependencies: ``urllib`` and ``json``. The client talks to free public
endpoints, rotates away from an endpoint that fails or rate-limits, and batches
requests so a block's receipts cost a handful of HTTP round trips instead of
one per transaction.

It reads and nothing else: no keys, no signing, no state-changing methods are
exposed by the helpers here.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

USER_AGENT = "abi-lab/2.0 (+https://github.com/yashrajpge/evm-abi-lab)"

# Free, keyless public endpoints. Any of them can rate-limit or go down; the
# client rotates to the next one and remembers what failed.
DEFAULT_ENDPOINTS = (
    "https://ethereum-rpc.publicnode.com",
    "https://eth.drpc.org",
    "https://1rpc.io/eth",
)

BATCH_LIMIT = 50
MAX_RETRIES = 2


class RpcError(Exception):
    """A JSON-RPC error returned by the endpoint."""

    def __init__(self, message: str, code: int | None = None, data: Any = None):
        super().__init__(message)
        self.code = code
        self.data = data


class TransportError(RpcError):
    """The endpoint could not be reached, or returned something that is not JSON."""


@dataclass
class Rpc:
    """A JSON-RPC client that rotates across endpoints."""

    endpoints: Sequence[str] = DEFAULT_ENDPOINTS
    timeout: float = 25.0
    sleep: float = 0.0
    calls: int = 0
    failures: dict[str, int] = field(default_factory=dict)
    _current: int = 0

    def __post_init__(self) -> None:
        if not self.endpoints:
            self.endpoints = DEFAULT_ENDPOINTS
        self._current = 0

    @property
    def endpoint(self) -> str:
        return self.endpoints[self._current % len(self.endpoints)]

    def _rotate(self) -> None:
        self.failures[self.endpoint] = self.failures.get(self.endpoint, 0) + 1
        self._current += 1

    def _post(self, payload: Any) -> Any:
        body = json.dumps(payload).encode("utf-8")
        last_error: Exception | None = None
        for attempt in range(len(self.endpoints) * (MAX_RETRIES + 1)):
            url = self.endpoint
            request = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read().decode("utf-8", "replace")
                self.calls += 1
                if self.sleep:
                    time.sleep(self.sleep)
                return json.loads(raw)
            except urllib.error.HTTPError as error:
                detail = ""
                try:
                    detail = error.read().decode("utf-8", "replace")[:200]
                except Exception:  # pragma: no cover - best effort only
                    pass
                last_error = TransportError(f"HTTP {error.code} from {url}: {detail}")
                # 4xx other than 429 will not improve by retrying the same host.
                self._rotate()
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                last_error = TransportError(f"{url} unreachable: {error}")
                self._rotate()
            except json.JSONDecodeError as error:
                last_error = TransportError(f"{url} returned non-JSON: {error}")
                self._rotate()
        raise last_error if last_error is not None else TransportError("no endpoint answered")

    def call(self, method: str, params: Sequence[Any] | None = None) -> Any:
        """One JSON-RPC call, returning its result."""
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params or [])}
        response = self._post(payload)
        if isinstance(response, dict) and response.get("error"):
            error = response["error"]
            raise RpcError(str(error.get("message", "rpc error")), error.get("code"), error.get("data"))
        if not isinstance(response, dict) or "result" not in response:
            raise TransportError(f"unexpected response shape: {str(response)[:200]}")
        return response["result"]

    def batch(self, calls: Iterable[tuple[str, Sequence[Any]]]) -> list[Any]:
        """Run calls in JSON-RPC batches, returning results in the order given.

        A call that the endpoint rejects comes back as an ``RpcError`` instance
        in its slot rather than raising, so one bad receipt does not lose a
        whole block.
        """
        pending = list(calls)
        results: list[Any] = []
        for start in range(0, len(pending), BATCH_LIMIT):
            chunk = pending[start : start + BATCH_LIMIT]
            payload = [
                {"jsonrpc": "2.0", "id": index, "method": method, "params": list(params)}
                for index, (method, params) in enumerate(chunk)
            ]
            response = self._post(payload)
            if isinstance(response, dict):  # some endpoints reject batches outright
                raise TransportError(f"batch rejected: {str(response)[:200]}")
            by_id: dict[int, Any] = {}
            for item in response:
                if not isinstance(item, dict):
                    continue
                if item.get("error"):
                    error = item["error"]
                    by_id[item.get("id")] = RpcError(
                        str(error.get("message", "rpc error")), error.get("code"), error.get("data")
                    )
                else:
                    by_id[item.get("id")] = item.get("result")
            for index in range(len(chunk)):
                results.append(by_id.get(index, RpcError("missing from batch response")))
        return results

    # -- read helpers -----------------------------------------------------

    def chain_id(self) -> int:
        return int(self.call("eth_chainId"), 16)

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber"), 16)

    def get_block(self, number: int | str, full_transactions: bool = True) -> dict:
        tag = hex(number) if isinstance(number, int) else number
        block = self.call("eth_getBlockByNumber", [tag, full_transactions])
        if block is None:
            raise RpcError(f"block {tag} not found")
        return block

    def get_receipt(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionReceipt", [tx_hash])

    def get_receipts(self, hashes: Sequence[str]) -> list[Any]:
        return self.batch([("eth_getTransactionReceipt", [tx_hash]) for tx_hash in hashes])

    def get_transaction(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionByHash", [tx_hash])


def wei_to_eth(value: int) -> float:
    return value / 10**18
