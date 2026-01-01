"""
HTTP client utilities với retry và error handling
"""
import asyncio
import httpx
from typing import Optional, Dict, Any
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
    retry_if_result,
    RetryCallState
)
from loguru import logger
import time


class HTTPClient:
    """HTTP client với retry logic, error handling, và connection reuse"""
    
    def __init__(
        self,
        timeout: int = 30,
        max_retries: int = 3,
        base_url: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        rate_limit_delay: float = 0.0
    ):
        """
        Initialize HTTP client
        
        Args:
            timeout: Request timeout (seconds)
            max_retries: Số lần retry tối đa
            base_url: Base URL (optional)
            headers: Default headers
            rate_limit_delay: Khoảng thời gian tối thiểu giữa các requests (seconds)
        """
        self.timeout = timeout
        self.max_retries = max_retries
        self.base_url = base_url
        self.default_headers = headers or {}
        self.rate_limit_delay = rate_limit_delay
        
        # Reuse connection - tạo client một lần
        self._client: Optional[httpx.AsyncClient] = None
        self._last_request_time: float = 0.0
        self._lock = asyncio.Lock()  # Lock để đảm bảo thread-safety cho rate limiting
    
    async def _get_client(self) -> httpx.AsyncClient:
        """Lấy hoặc tạo AsyncClient (reuse connection)"""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                base_url=self.base_url,
                headers=self.default_headers
            )
        return self._client
    
    async def _apply_rate_limit(self):
        """Áp dụng rate limiting nếu được cấu hình"""
        if self.rate_limit_delay > 0:
            async with self._lock:
                elapsed = time.time() - self._last_request_time
                if elapsed < self.rate_limit_delay:
                    await asyncio.sleep(self.rate_limit_delay - elapsed)
                self._last_request_time = time.time()
    
    def _should_retry(self, exc: Exception) -> bool:
        """
        Kiểm tra xem exception có nên được retry không
        Không retry HTTP logic errors (4xx), chỉ retry network errors và server errors (5xx)
        """
        # Retry network errors và timeout
        if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError)):
            return True
        
        # Retry server errors (5xx)
        if isinstance(exc, httpx.HTTPStatusError):
            if exc.response.status_code >= 500:
                return True
        
        # Không retry client errors (4xx)
        return False
    
    async def get(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> httpx.Response:
        """
        GET request với retry (không retry 4xx errors)
        
        Args:
            url: Request URL
            params: Query parameters
            headers: Request headers
            **kwargs: Additional httpx arguments
        
        Returns:
            Response object
        """
        # Áp dụng rate limiting
        await self._apply_rate_limit()
        
        # Lấy client (reuse connection)
        client = await self._get_client()
        
        # Merge headers
        final_headers = {**self.default_headers, **(headers or {})}
        
        # ✅ FIX: Log retry policy
        logger.debug(f"Request to {url} with max_retries={self.max_retries}")
        
        # Retry logic với tenacity
        @retry(
            stop=stop_after_attempt(self.max_retries + 1),  # +1 vì lần đầu không tính là retry
            wait=wait_exponential(multiplier=1, min=1, max=10),
            retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError)),
            reraise=True,
            before_sleep=lambda retry_state: logger.warning(
                f"Retry attempt {retry_state.attempt_number}/{self.max_retries + 1} for {url}: {retry_state.outcome.exception()}"
            ) if retry_state.attempt_number > 1 else None
        )
        async def _do_request():
            try:
                # Nếu có base_url, url đã được xử lý bởi client.base_url
                # Nếu không, cần full URL
                request_url = url if self.base_url else url
                response = await client.get(
                    request_url,
                    params=params,
                    headers=final_headers,
                    **kwargs
                )
                
                # Kiểm tra status code - raise exception cho 4xx và 5xx
                # Nhưng chỉ retry 5xx (được handle bởi retry decorator)
                if response.status_code >= 500:
                    # Server error - sẽ được retry
                    raise httpx.HTTPStatusError(
                        f"Server error {response.status_code}",
                        request=response.request,
                        response=response
                    )
                elif response.status_code >= 400:
                    # Client error (4xx) - không retry, chỉ raise
                    response.raise_for_status()
                
                return response
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError) as e:
                logger.warning(f"Network error for {url}: {e}, retrying...")
                raise
            except httpx.HTTPStatusError as e:
                # 4xx errors - không retry
                if 400 <= e.response.status_code < 500:
                    logger.error(f"HTTP client error {e.response.status_code} for {url}: {e}")
                    raise
                # 5xx errors - sẽ được retry bởi decorator
                logger.warning(f"HTTP server error {e.response.status_code} for {url}: {e}, retrying...")
                raise
        
        return await _do_request()
    
    async def post(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        **kwargs
    ) -> httpx.Response:
        """
        POST request với retry (không retry 4xx errors)
        
        Args:
            url: Request URL
            data: Form data
            json: JSON data
            headers: Request headers
            **kwargs: Additional httpx arguments
        
        Returns:
            Response object
        """
        # Áp dụng rate limiting
        await self._apply_rate_limit()
        
        # Lấy client (reuse connection)
        client = await self._get_client()
        
        # Merge headers
        final_headers = {**self.default_headers, **(headers or {})}
        
        # Retry logic với tenacity
        @retry(
            stop=stop_after_attempt(self.max_retries + 1),
            wait=wait_exponential(multiplier=1, min=1, max=10),
            retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError)),
            reraise=True
        )
        async def _do_request():
            try:
                request_url = url if self.base_url else url
                response = await client.post(
                    request_url,
                    data=data,
                    json=json,
                    headers=final_headers,
                    **kwargs
                )
                
                # Kiểm tra status code
                if response.status_code >= 500:
                    raise httpx.HTTPStatusError(
                        f"Server error {response.status_code}",
                        request=response.request,
                        response=response
                    )
                elif response.status_code >= 400:
                    response.raise_for_status()
                
                return response
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ConnectError) as e:
                logger.warning(f"Network error for {url}: {e}, retrying...")
                raise
            except httpx.HTTPStatusError as e:
                # 4xx errors - không retry
                if 400 <= e.response.status_code < 500:
                    logger.error(f"HTTP client error {e.response.status_code} for {url}: {e}")
                    raise
                # 5xx errors - sẽ được retry
                logger.warning(f"HTTP server error {e.response.status_code} for {url}: {e}, retrying...")
                raise
        
        return await _do_request()
    
    async def fetch_json(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
        """
        Fetch JSON response
        
        Args:
            url: Request URL
            params: Query parameters
            headers: Request headers
        
        Returns:
            JSON data as dict
        """
        response = await self.get(url, params=params, headers=headers)
        return response.json()
    
    async def close(self):
        """Đóng HTTP client connection (nên gọi khi không dùng nữa)"""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
    
    async def __aenter__(self):
        """Context manager entry"""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - tự động close"""
        await self.close()


async def rate_limit_delay(last_request_time: float, min_delay: float = 1.0):
    """
    Đảm bảo rate limiting giữa các requests
    
    Args:
        last_request_time: Timestamp của request cuối
        min_delay: Khoảng thời gian tối thiểu giữa các request (seconds)
    """
    elapsed = time.time() - last_request_time
    if elapsed < min_delay:
        await asyncio.sleep(min_delay - elapsed)

