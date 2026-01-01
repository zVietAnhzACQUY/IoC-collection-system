"""
Base collector class for all IOC collection sources
"""
import asyncio
from abc import ABC, abstractmethod
from typing import List, Optional
from datetime import datetime

from src.models.ioc import IOC, CollectionResult
from src.utils.http import HTTPClient
from src.utils.logger import get_logger, PipelineStage


class BaseCollector(ABC):
    """Base class for all collectors"""
    
    def __init__(
        self,
        name: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout: int = 30,
        max_retries: int = 3,
        rate_limit_delay: float = 1.0
    ):
        """
        Initialize collector
        
        Args:
            name: Collector name
            base_url: API base URL
            api_key: API key (if needed)
            timeout: Request timeout
            max_retries: Number of retries
            rate_limit_delay: Delay between requests (seconds)
        """
        self.name = name
        self.base_url = base_url
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.rate_limit_delay = rate_limit_delay
        
        # HTTP client
        headers = {}
        if api_key:
            headers = self._get_auth_headers(api_key)
        
        self.http_client = HTTPClient(
            timeout=timeout,
            max_retries=max_retries,
            base_url=base_url,
            headers=headers
        )
        
        self._last_request_time = 0.0
        self._rate_limit_lock = asyncio.Lock()  # Lock to ensure rate limiting is thread-safe
    
    def _get_auth_headers(self, api_key: str) -> dict:
        """
        Create authentication headers (override in subclass if different format needed)
        
        Args:
            api_key: API key
        
        Returns:
            Headers dict
        """
        return {"Key": api_key, "Accept": "application/json"}
    
    async def _rate_limit(self):
        """
        Ensure rate limiting (thread-safe with Lock)
        
        Use get_running_loop() instead of get_event_loop() to avoid errors
        when running in an environment with an active event loop.
        """
        async with self._rate_limit_lock:
            loop = asyncio.get_running_loop()
            elapsed = loop.time() - self._last_request_time
            if elapsed < self.rate_limit_delay:
                await asyncio.sleep(self.rate_limit_delay - elapsed)
            self._last_request_time = loop.time()
    
    async def _request(self, method: str, url: str, **kwargs):
        """
        ✅ FIX: Wrapper for HTTP requests with automatic rate limiting
        
        Automatically enforce rate limiting so subclass doesn't need to remember to call _rate_limit()
        
        ⚠️ IMPORTANT: Subclass SHOULD use this method instead of calling http_client.get/post() directly
        to ensure rate limiting is automatically enforced.
        
        Args:
            method: HTTP method ('get', 'post', etc.)
            url: Request URL
            **kwargs: Additional arguments for HTTPClient method
        
        Returns:
            Response object
        
        Example:
            # ✅ CORRECT: Use _request() to enforce rate limiting
            response = await self._request("get", "/endpoint", params=params)
            
            # ❌ WRONG: Call http_client directly (may forget rate limiting)
            response = await self.http_client.get("/endpoint", params=params)
        """
        # ✅ FIX: Automatically enforce rate limiting
        await self._rate_limit()
        
        # Call corresponding method from http_client
        http_method = getattr(self.http_client, method.lower())
        return await http_method(url, **kwargs)
    
    @abstractmethod
    async def collect(self, limit: Optional[int] = None, since: Optional[datetime] = None) -> List[IOC]:
        """
        Collect IOCs from source
        
        Args:
            limit: Limit number of IOCs
            since: Only get IOCs created/added after this time (optional)
                   ⚠️ Best-effort filter: Some collectors may not support since parameter
                   and will skip or convert to different format (e.g.: maxAgeInDays)
        
        Returns:
            List of IOCs
        """
        pass
    
    @abstractmethod
    def _parse_iocs(self, data: dict) -> List[IOC]:
        """
        Parse data from API response into IOC list
        
        Args:
            data: Response data from API
        
        Returns:
            List of IOCs
        """
        pass
    
    async def collect_with_result(self, limit: Optional[int] = None, since: Optional[datetime] = None) -> CollectionResult:
        """
        Collect IOCs and return CollectionResult (wrapper with logging and error handling)
        
        ✅ FIX: Separate failed_requests and failed_parses for more accurate tracking
        
        Args:
            limit: Limit number of IOCs
            since: Only get IOCs created/added after this time (optional)
                   ⚠️ Best-effort filter: Some collectors may not support
        
        Returns:
            CollectionResult
        """
        log = get_logger(component=self.name, stage=PipelineStage.COLLECT)
        start_time = datetime.now()
        errors = []
        iocs = []
        failed_requests = 0
        failed_parses = 0
        
        try:
            since_str = f" (from {since})" if since else ""
            log.info(f"Starting collection from {self.name}{since_str}")
            iocs = await self.collect(limit=limit, since=since)
            log.info(f"Successfully collected {len(iocs)} IOCs from {self.name}")
        except Exception as e:
            error_msg = f"Error collecting from {self.name}: {str(e)}"
            log.error(error_msg, exc_info=True)
            errors.append(error_msg)
            # ✅ FIX: Classify error - request error or parse error?
            error_str = str(e).lower()
            if "parse" in error_str or "json" in error_str or "decode" in error_str:
                failed_parses += 1
            else:
                failed_requests += 1
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        return CollectionResult(
            source=self.name,
            total_collected=len(iocs),
            successful=len(iocs),
            failed=len(errors),  # Backward compatibility
            failed_requests=failed_requests,  # ✅ FIX: Number of failed requests
            failed_parses=failed_parses,  # ✅ FIX: Number of failed parses
            errors=errors,
            iocs=iocs,
            collection_time=start_time,
            duration_seconds=duration
        )
    
    async def shutdown(self):
        """
        ✅ FIX: Graceful shutdown - close HTTP client connection
        
        Should be called by Engine on shutdown to cleanup resources
        """
        if self.http_client:
            try:
                await self.http_client.close()
                log = get_logger(component=self.name, stage=PipelineStage.COLLECT)
                log.debug(f"Closed HTTP client for {self.name}")
            except Exception as e:
                log = get_logger(component=self.name, stage=PipelineStage.COLLECT)
                log.warning(f"Error closing HTTP client for {self.name}: {e}")

