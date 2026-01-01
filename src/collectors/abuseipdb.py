"""
Collector for AbuseIPDB
"""
from typing import List, Optional
from datetime import datetime, timedelta

from src.collectors.base import BaseCollector
from src.models.ioc import IOC, IOCType, ThreatType
from src.utils.logger import get_logger, PipelineStage
from configs.settings import ABUSEIPDB_API_KEY


class AbuseIPDBCollector(BaseCollector):
    """Collector for AbuseIPDB - collects abused IP addresses"""
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(
            name="abuseipdb",
            base_url="https://api.abuseipdb.com/api/v2",
            api_key=api_key or ABUSEIPDB_API_KEY,
            rate_limit_delay=0.5
        )
        self.log = get_logger(component="abuseipdb", stage=PipelineStage.COLLECT)
        # Flag to track if AbuseIPDB is rate limited (429)
        self._rate_limited = False
    
    def _get_auth_headers(self, api_key: str) -> dict:
        """AbuseIPDB uses Key header"""
        return {"Key": api_key, "Accept": "application/json"}
    
    async def collect(self, limit: Optional[int] = None, since: Optional[datetime] = None) -> List[IOC]:
        """
        Collect IPs from AbuseIPDB blacklist
        
        Args:
            limit: Limit number of IPs
            since: Only get IOCs after this time (optional)
                   ⚠️ Best-effort filter: AbuseIPDB API doesn't support since directly,
                   will convert to maxAgeInDays (approximate)
        
        Returns:
            List of IOCs
        """
        # Reset rate limit flag at the start of each collection
        self._rate_limited = False
        
        # ✅ FIX: Check if already rate limited
        if self._rate_limited:
            self.log.warning("AbuseIPDB is rate limited (429). Skipping collection to avoid API key lockout.")
            return []
        
        # ✅ FIX: No need to call _rate_limit() anymore because _request() enforces automatically
        
        # AbuseIPDB doesn't support since parameter directly
        # Convert since → maxAgeInDays (approximate)
        max_age_days = 90  # Default: 90 days
        if since:
            days_diff = (datetime.now() - since).days
            if days_diff > 0:
                max_age_days = min(days_diff, 365)  # Maximum limit 365 days
                self.log.info(
                    f"AbuseIPDB does not support 'since' directly. "
                    f"Convert since={since} → maxAgeInDays={max_age_days} (approximate)"
                )
            else:
                self.log.warning(
                    f"since={since} is in the future, using default maxAgeInDays={max_age_days}"
                )
        else:
            self.log.debug("AbuseIPDB: No since parameter, using default maxAgeInDays")
        
        # Collect blacklist - only get IPs with most reports
        params = {
            "confidenceMinimum": 75,  # Minimum confidence 75%
            "limit": limit or 1000,
            "maxAgeInDays": max_age_days
        }
        
        try:
            # ✅ FIX: Use _request() wrapper to automatically enforce rate limiting
            # No need to call _rate_limit() anymore because it's enforced in _request()
            response = await self._request("get", "/blacklist", params=params)
            data = response.json()
            
            if "data" in data:
                # ✅ FIX: Parse IOCs and then call /check API to get totalReports for each IP
                iocs = await self._parse_iocs(data["data"])
                return iocs
            else:
                self.log.warning(f"No data from AbuseIPDB: {data}")
                return []
        except Exception as e:
            error_msg = str(e)
            # Check if it's a 429 rate limit error
            if "429" in error_msg or "Too Many Requests" in error_msg or (hasattr(e, 'response') and hasattr(e.response, 'status_code') and e.response.status_code == 429):
                self._rate_limited = True
                self.log.warning("AbuseIPDB rate limit (429) detected. Skipping AbuseIPDB collection for this run to avoid API key lockout.")
                return []
            self.log.error(f"Error collecting from AbuseIPDB: {e}")
            return []
    
    async def _fetch_total_reports(self, ip_address: str) -> int:
        """
        ✅ FIX: Call /check API to get totalReports for an IP
        
        Args:
            ip_address: IP address to check
        
        Returns:
            totalReports (0 if error)
        """
        # Check if rate limited
        if self._rate_limited:
            return 0
        
        try:
            # ✅ FIX: Use _request() wrapper to automatically enforce rate limiting
            response = await self._request("get", "/check", params={
                "ipAddress": ip_address,
                "maxAgeInDays": 90,
                "verbose": ""
            })
            check_data = response.json()
            
            if "data" in check_data:
                return check_data["data"].get("totalReports", 0)
        except Exception as e:
            error_msg = str(e)
            # Check if it's a 429 rate limit error
            if "429" in error_msg or "Too Many Requests" in error_msg or (hasattr(e, 'response') and hasattr(e.response, 'status_code') and e.response.status_code == 429):
                self._rate_limited = True
                self.log.warning(f"AbuseIPDB rate limit (429) detected while fetching totalReports. Skipping remaining AbuseIPDB requests for this run.")
                return 0
            self.log.debug(f"Cannot get totalReports for {ip_address}: {e}")
        
        return 0
    
    async def _fetch_total_reports_batch(self, ip_addresses: List[str]) -> dict:
        """
        ✅ FIX: Call /check API batch to get totalReports for multiple IPs (more optimized)
        
        Args:
            ip_addresses: List of IP addresses to check
        
        Returns:
            Dict {ip: totalReports}
        """
        results = {}
        
        # Call in parallel with concurrency limit to avoid rate limit
        import asyncio
        semaphore = asyncio.Semaphore(5)  # Maximum 5 concurrent requests
        
        async def fetch_one(ip: str):
            async with semaphore:
                total_reports = await self._fetch_total_reports(ip)
                results[ip] = total_reports
        
        # Call batch
        tasks = [fetch_one(ip) for ip in ip_addresses]
        await asyncio.gather(*tasks, return_exceptions=True)
        
        return results
    
    async def _parse_iocs(self, data: List[dict]) -> List[IOC]:
        """
        Parse AbuseIPDB response into IOC objects
        
        ✅ FIX: This method is async to be able to call /check API to get totalReports (batch)
        
        Args:
            data: List of IP records from API
        
        Returns:
            List of IOCs
        """
        iocs = []
        ip_to_item = {}  # Map IP -> IOC to update totalReports later
        
        # Step 1: Parse all IOCs first (without calling API)
        for item in data:
            try:
                # ✅ FIX: Determine threat_type from AbuseIPDB categories and score
                threat_type = ThreatType.UNKNOWN
                is_whitelisted = item.get("isWhitelisted", False)
                abuse_score = item.get("abuseConfidenceScore", 0)
                
                # Get categories from AbuseIPDB (if available)
                categories = item.get("categoryIds", [])
                
                # Map AbuseIPDB categories to ThreatType (according to config)
                category_mapping = {
                    18: ThreatType.BRUTE_FORCE,  # SSH brute-force
                    22: ThreatType.BRUTE_FORCE,   # SSH attacks
                    11: ThreatType.EXPLOIT,      # Web application exploit
                    15: ThreatType.EXPLOIT,      # DDoS
                    4: ThreatType.SPAM,           # Spam
                    3: ThreatType.SPAM,          # Fraud Orders
                }
                
                # Priority: categories > score
                if categories:
                    # Find threat_type from categories (priority BRUTE_FORCE > EXPLOIT > SPAM)
                    for cat_id in categories:
                        if cat_id in category_mapping:
                            mapped_type = category_mapping[cat_id]
                            # Choose threat_type with highest priority (smaller number)
                            if threat_type == ThreatType.UNKNOWN:
                                threat_type = mapped_type
                            elif mapped_type == ThreatType.BRUTE_FORCE:
                                threat_type = ThreatType.BRUTE_FORCE  # BRUTE_FORCE has highest priority
                            elif mapped_type == ThreatType.EXPLOIT and threat_type != ThreatType.BRUTE_FORCE:
                                threat_type = ThreatType.EXPLOIT
                            elif mapped_type == ThreatType.SPAM and threat_type == ThreatType.UNKNOWN:
                                threat_type = ThreatType.SPAM
                
                # Fallback: If no categories, use score as hint
                if threat_type == ThreatType.UNKNOWN and not is_whitelisted:
                    if abuse_score >= 75:
                        # High score but no category → could be scanning or malware
                        # Let ThreatLabeler decide based on enrichment data
                        threat_type = ThreatType.UNKNOWN
                    elif abuse_score >= 50:
                        # Medium score → could be scanning
                        threat_type = ThreatType.SCANNING
                
                # Calculate confidence from abuseConfidenceScore (0-100) -> convert to 0.0-1.0
                confidence = item.get("abuseConfidenceScore", 0) / 100.0
                
                # Get domain from domain or hostnames
                domain = item.get("domain")
                if not domain and item.get("hostnames"):
                    hostnames = item.get("hostnames", [])
                    if hostnames:
                        domain = hostnames[0]
                
                # source_id: Combine IP with timestamp to distinguish version/report
                # Avoid duplicates when IP is reported again with different scoring
                ip_address = item.get("ipAddress", "")
                last_reported = item.get("lastReportedAt", "")
                source_id = f"{ip_address}-{last_reported}" if last_reported else ip_address
                
                # ✅ FIX: Parse last_seen from lastReportedAt
                last_seen = None
                if last_reported:
                    try:
                        # AbuseIPDB returns ISO format: "2025-12-24T17:16:58+00:00"
                        last_seen = datetime.fromisoformat(last_reported.replace('Z', '+00:00'))
                    except (ValueError, TypeError) as e:
                        self.log.debug(f"Cannot parse lastReportedAt '{last_reported}': {e}")
                
                # Normalize source_metadata: only keep fields that blacklist API has
                # Remove fields that can be null to ensure clean schema
                source_metadata = {}
                
                # abuseConfidenceScore: always present (0-100)
                if abuse_score is not None:
                    source_metadata["abuseConfidenceScore"] = abuse_score
                
                # countryCode: may or may not be present
                country_code = item.get("countryCode")
                if country_code:
                    source_metadata["countryCode"] = country_code
                
                # ✅ FIX: totalReports - will be fetched later via batch for optimization
                # Temporarily set to 0, will be updated later
                source_metadata["totalReports"] = 0
                
                # lastReportedAt: may or may not be present
                if last_reported:
                    source_metadata["lastReportedAt"] = last_reported
                
                # ✅ FIX: Extract tags from metadata (country, usageType, etc.)
                tags = []
                if country_code:
                    tags.append(f"country:{country_code}")
                usage_type = item.get("usageType")
                if usage_type:
                    tags.append(f"usage:{usage_type}")
                if abuse_score >= 75:
                    tags.append("high-confidence")
                elif abuse_score >= 50:
                    tags.append("medium-confidence")
                
                # ✅ FIX: Add categories to source_metadata so ThreatLabeler can use them
                if categories:
                    source_metadata["categoryIds"] = categories
                
                # ✅ FIX: Set references with AbuseIPDB URL
                references = []
                if ip_address:
                    # AbuseIPDB URL to view IP details
                    references.append(f"https://www.abuseipdb.com/check/{ip_address}")
                
                ioc = IOC(
                    value=ip_address,
                    type=IOCType.IP,
                    threat_type=threat_type,
                    source="abuseipdb",
                    source_id=source_id,
                    confidence=confidence,
                    description=f"AbuseIPDB: {country_code or 'Unknown'} - {abuse_score}% confidence",
                    tags=tags,  # ✅ FIX: Set tags from metadata
                    references=references,  # ✅ FIX: Set references with AbuseIPDB URL
                    first_seen=None,  # AbuseIPDB blacklist doesn't have first_seen
                    last_seen=last_seen,  # ✅ FIX: Parse from lastReportedAt
                    source_metadata=source_metadata,
                    enrichment_data={}  # Will be added after enrichment
                )
                
                iocs.append(ioc)
                ip_to_item[ip_address] = ioc  # Save to update totalReports later
            except Exception as e:
                self.log.warning(f"Error parsing IOC from AbuseIPDB: {e}")
                continue
        
        # Step 2: Call /check API batch to get totalReports (only for IPs with abuseConfidenceScore >= 75)
        # ✅ FIX: Only get totalReports for important IPs to optimize performance
        # Skip if rate limited
        if not self._rate_limited:
            important_ips = [
                ip for ip, ioc in ip_to_item.items() 
                if ioc.source_metadata.get("abuseConfidenceScore", 0) >= 75
            ]
            
            if important_ips:
                self.log.debug(f"Getting totalReports for {len(important_ips)}/{len(iocs)} important IPs (abuseConfidenceScore >= 75)")
                total_reports_map = await self._fetch_total_reports_batch(important_ips)
                
                # Update totalReports into source_metadata
                for ip, total_reports in total_reports_map.items():
                    if ip in ip_to_item:
                        ip_to_item[ip].source_metadata["totalReports"] = total_reports
        else:
            self.log.debug("Skipping totalReports fetch (AbuseIPDB rate limited)")
        
        return iocs

