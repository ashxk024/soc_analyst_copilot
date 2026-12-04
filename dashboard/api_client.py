"""Small HTTP client the dashboard uses to talk to the FastAPI backend."""

from __future__ import annotations

from typing import Any

import httpx


class ApiError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ApiClient:
    def __init__(self, base_url: str, timeout: float = 600, client: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(timeout=httpx.Timeout(timeout, connect=5.0))

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self.client.request(method, f"{self.base_url}{path}", **kwargs)
        except httpx.ConnectError as exc:
            raise ApiError(f"Cannot reach the API at {self.base_url}. Start it with: "
                           "uvicorn soc_copilot.api.app:app") from exc
        except httpx.TimeoutException as exc:
            raise ApiError("The API did not answer in time (AI analysis can be slow on CPU).") from exc
        except httpx.HTTPError as exc:
            raise ApiError(f"API request failed: {exc}") from exc
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            raise ApiError(str(detail), response.status_code)
        return response

    def get(self, path: str, **params: Any) -> Any:
        clean = {key: value for key, value in params.items() if value not in (None, "")}
        return self._request("GET", path, params=clean).json()

    def get_bytes(self, path: str, **params: Any) -> bytes:
        return self._request("GET", path, params=params).content

    def post(self, path: str, **kwargs: Any) -> Any:
        return self._request("POST", path, **kwargs).json()

    def patch(self, path: str, payload: dict) -> Any:
        return self._request("PATCH", path, json=payload).json()

    def put(self, path: str, payload: dict) -> Any:
        return self._request("PUT", path, json=payload).json()
