"""
Collector for URLHaus
"""
from typing import List, Optional
from datetime import datetime, timedelta
from loguru import logger
import os

from src.collectors.base import BaseCollector
from src.models.ioc import IOC, IOCType, ThreatType


class URLHausCollector(BaseCollector):
    """Collector for URLHaus - collects malicious URLs"""
    
    def __init__(self, api_key: Optional[str] = None):
        # URLHaus can use Auth-Key (optional)
        urlhaus_key = api_key or os.getenv("URLHAUS_API_KEY", "")
        self.urlhaus_api_key = urlhaus_key
        
        # Create headers with Auth-Key if available
        headers = {"Accept": "application/json"}
        if urlhaus_key:
            headers["Auth-Key"] = urlhaus_key
        
        # Initialize HTTP client with correct headers
        from src.utils.http import HTTPClient
        self._http_client_headers = headers
        
        super().__init__(
            name="urlhaus",
            base_url="https://urlhaus-api.abuse.ch/v1",
            api_key=None,  # Don't use api_key parameter
            rate_limit_delay=0.5
        )
    
        # Override HTTP client with correct headers
        self.http_client = HTTPClient(
            timeout=self.timeout,
            max_retries=self.max_retries,
            base_url=self.base_url,
            headers=headers
        )
    
    async def collect(self, limit: Optional[int] = None, since: Optional[datetime] = None) -> List[IOC]:
        """
        Collect URLs from URLHaus
        
        Args:
            limit: Limit number of URLs
            since: Only get URLs added after this time
        
        Returns:
            List of IOCs
        """
        await self._rate_limit()
        
        iocs = []
        
        try:
            # URLHaus API: GET request
            # Endpoint: /urls/recent/ - returns URLs added in last 3 days (max 1000)
            await self._rate_limit()
            
            # Build URL with limit parameter (if available)
            # Format: /urls/recent/limit/{limit}/
            request_limit = min(limit or 1000, 1000)  # URLHaus maximum limit 1000
            endpoint = "/urls/recent/"
            if request_limit < 1000:  # Only add limit if less than 1000
                endpoint = f"/urls/recent/limit/{request_limit}/"
            
            # URLHaus API uses GET request
            # Headers already set in HTTPClient (may have Auth-Key)
            response = await self.http_client.get(endpoint)
            
            data = response.json()
            
            if data.get("query_status") != "ok":
                logger.warning(f"URLHaus query status: {data.get('query_status')}")
                if data.get("query_status") == "no_results":
                    logger.info("URLHaus: No new URLs")
                return []
            
            urls = data.get("urls", [])
            if not urls:
                return []
            
            # ✅ FIX: URLHaus API only returns URLs within last 3 days
            # If since < 3 days ago, no need to filter because API already limits
            # If since >= 3 days ago, filter to only get URLs after since
            if since:
                from datetime import timedelta
                three_days_ago = datetime.now() - timedelta(days=3)
                
                # Only filter if since is more recent than 3 days (i.e., API may return URLs older than since)
                if since > three_days_ago:
                    filtered_urls = []
                    for url_data in urls:
                        date_added_str = url_data.get("date_added")
                        if date_added_str:
                            try:
                                # URLHaus date format: "2024-12-15 10:30:00"
                                date_added = datetime.strptime(date_added_str, "%Y-%m-%d %H:%M:%S")
                                if date_added >= since:
                                    filtered_urls.append(url_data)
                            except (ValueError, TypeError) as e:
                                logger.debug(f"Cannot parse date_added '{date_added_str}': {e}")
                                # If cannot parse, keep for safety
                                filtered_urls.append(url_data)
                        else:
                            # If no date_added, keep for safety
                            filtered_urls.append(url_data)
                    urls = filtered_urls
                    logger.info(f"URLHaus: Filtered from {len(data.get('urls', []))} down to {len(filtered_urls)} URLs after {since}")
                else:
                    # since <= 3 days ago → API already filtered, no need to filter more
                    logger.debug(f"URLHaus: since ({since}) <= 3 days ago, no need to filter (API already limited)")
            
            parsed = self._parse_iocs({"urls": urls})
            
            if limit:
                parsed = parsed[:limit]
            
            return parsed
        except Exception as e:
            logger.error(f"Error collecting from URLHaus: {e}")
            return []
    
    def _parse_iocs(self, data: dict) -> List[IOC]:
        """
        Parse URLHaus response into IOC objects
        
        Args:
            data: Response data from API
        
        Returns:
            List of IOCs
        """
        iocs = []
        
        urls_list = data.get("urls", [])
        if not isinstance(urls_list, list):
            return []
        
        for url_data in urls_list:
            try:
                if not isinstance(url_data, dict):
                    continue
                    
                url = url_data.get("url", "")
                if not url:
                    continue
                
                # Determine threat type from tags - handle None
                threat_type = ThreatType.MALWARE
                tags_list = url_data.get("tags")
                if tags_list is None:
                    tags_list = []
                elif not isinstance(tags_list, list):
                    tags_list = []
                
                if "phishing" in tags_list:
                    threat_type = ThreatType.PHISHING
                
                # Extract domain if available
                domain = url_data.get("host", "") or ""
                
                # ✅ FIX: Get confidence from source_metadata if available, don't hardcode
                # URLHaus doesn't have confidence score in API, so use -1 to mark as unavailable
                confidence = -1.0
                
                # Parse first_seen from date_added if available
                first_seen = None
                date_added_str = url_data.get("date_added")
                if date_added_str:
                    try:
                        first_seen = datetime.strptime(date_added_str, "%Y-%m-%d %H:%M:%S")
                    except (ValueError, TypeError):
                        pass
                
                # Improve description
                threat = url_data.get("threat", "")
                status = url_data.get("status", "unknown")
                if threat:
                    description = f"URLHaus: {threat} ({status})"
                else:
                    description = f"URLHaus: {status}"
                
                # ✅ FIX: Set references with URLHaus URL
                references = []
                urlhaus_id = url_data.get("id", "")
                if urlhaus_id:
                    references.append(f"https://urlhaus.abuse.ch/url/{urlhaus_id}/")
                urlhaus_ref = url_data.get("urlhaus_reference", "")
                if urlhaus_ref:
                    references.append(urlhaus_ref)
                
                ioc = IOC(
                    value=url,
                    type=IOCType.URL,
                    threat_type=threat_type,
                    source="urlhaus",
                    source_id=str(urlhaus_id),
                    confidence=confidence,  # Default 0.0, will be set from enrichment if available
                    description=description,
                    tags=tags_list,
                    references=references,  # ✅ FIX: Set references with URLHaus URL
                    first_seen=first_seen,
                    source_metadata={
                        "host": domain,
                        "status": url_data.get("status"),
                        "date_added": url_data.get("date_added"),
                        "threat": url_data.get("threat"),
                        "urlhaus_reference": url_data.get("urlhaus_reference", "")
                    },
                    enrichment_data={}  # Will be added after enrichment
                )
                
                iocs.append(ioc)
                
                # Add domain as separate IOC if available
                if domain:
                    domain_ioc = IOC(
                        value=domain,
                        type=IOCType.DOMAIN,
                        threat_type=threat_type,
                        source="urlhaus",
                        source_id=f"{url_data.get('id', '')}_domain",
                        confidence=confidence,  # Default 0.0, will be set from enrichment if available
                        description=f"Domain from URLHaus URL",
                        tags=tags_list,
                        references=references.copy() if references else [],  # ✅ FIX: Use same references as URL
                        first_seen=first_seen  # Use same first_seen as URL
                    )
                    iocs.append(domain_ioc)
                    
            except Exception as e:
                logger.warning(f"Error parsing URL from URLHaus: {e}")
                continue
        
        return iocs

