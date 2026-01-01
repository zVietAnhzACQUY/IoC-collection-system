"""
Collector for AlienVault OTX
"""
from typing import List, Optional
from datetime import datetime
from loguru import logger

from src.collectors.base import BaseCollector
from src.models.ioc import IOC, IOCType, ThreatType
from configs.settings import OTX_API_KEY


class AlienVaultOTXCollector(BaseCollector):
    """Collector for AlienVault OTX - collects IOCs from threat intelligence"""
    
    def __init__(self, api_key: Optional[str] = None):
        super().__init__(
            name="alienvault_otx",
            base_url="https://otx.alienvault.com/api/v1",
            api_key=api_key or OTX_API_KEY,
            rate_limit_delay=0.2
        )
    
    def _get_auth_headers(self, api_key: str) -> dict:
        """OTX uses X-OTX-API-KEY header"""
        return {"X-OTX-API-KEY": api_key}
    
    async def collect(self, limit: Optional[int] = None, since: Optional[datetime] = None) -> List[IOC]:
        """
        Collect IOCs from OTX pulses
        
        Args:
            limit: Limit number of IOCs
            since: Only get IOCs after this time (optional, will filter by indicator created timestamp)
        
        Returns:
            List of IOCs
        """
        await self._rate_limit()
        
        iocs = []
        page = 1
        max_pages = 10  # Limit number of pages
        
        try:
            total_pulses_checked = 0
            total_indicators_found = 0
            indicators_filtered_by_date = 0
            
            # ✅ FIX: Try getting pulses from subscribed first, if not available fallback to public
            endpoint = "/pulses/subscribed"
            use_public = False
            
            # If no API key, use public pulses
            if not self.api_key:
                endpoint = "/pulses/public"
                use_public = True
                logger.info("OTX: No API key, using public pulses")
            
            while len(iocs) < (limit or 1000) and page <= max_pages:
                await self._rate_limit()
                
                # Get latest pulses
                response = await self.http_client.get(
                    endpoint,
                    params={"page": page, "limit": 100}
                )
                data = response.json()
                
                if "results" not in data:
                    # If subscribed has no data and haven't tried public, fallback to public
                    if not use_public and self.api_key and page == 1:
                        logger.info("OTX: No subscribed pulses, switching to public pulses")
                        endpoint = "/pulses/public"
                        use_public = True
                        continue  # Retry with new endpoint
                    logger.debug(f"OTX: No 'results' in response page {page}")
                    break
                
                pulses = data.get("results", [])
                if not pulses:
                    # If subscribed has no data and haven't tried public, fallback to public
                    if not use_public and self.api_key and page == 1:
                        logger.info("OTX: No subscribed pulses, switching to public pulses")
                        endpoint = "/pulses/public"
                        use_public = True
                        continue  # Retry with new endpoint
                    break
                
                total_pulses_checked += len(pulses)
                logger.debug(f"OTX: Page {page}, got {len(pulses)} pulses from {endpoint}")
                
                # Parse IOCs from each pulse
                for pulse in pulses:
                    pulse_indicators_count = len(pulse.get("indicators", []))
                    total_indicators_found += pulse_indicators_count
                    
                    pulse_iocs = self._parse_pulse(pulse, since=since)
                    
                    if pulse_indicators_count > 0 and len(pulse_iocs) < pulse_indicators_count:
                        indicators_filtered_by_date += (pulse_indicators_count - len(pulse_iocs))
                    
                    iocs.extend(pulse_iocs)
                    
                    if limit and len(iocs) >= limit:
                        break
                
                if len(data.get("results", [])) < 100:
                    break  # No more data
                
                page += 1
            
            logger.info(f"OTX: Checked {total_pulses_checked} pulses from {endpoint}, found {total_indicators_found} indicators, "
                       f"filtered out {indicators_filtered_by_date} old indicators (before {since}), "
                       f"result: {len(iocs)} IOCs")
            
            return iocs[:limit] if limit else iocs
        except Exception as e:
            logger.error(f"Error collecting from OTX: {e}", exc_info=True)
            return []
    
    def _parse_pulse(self, pulse: dict, since: Optional[datetime] = None) -> List[IOC]:
        """
        Parse a pulse into IOC list
        
        Args:
            pulse: Pulse data from OTX API
            since: Only get indicators with created after this time (optional)
        
        Returns:
            List of IOCs
        """
        iocs = []
        pulse_id = pulse.get("id", "")
        pulse_name = pulse.get("name", "")
        
        # Parse indicators
        for indicator in pulse.get("indicators", []):
            try:
                # ✅ FIX: Filter by created date if since is available
                # If cannot parse date or no date, keep for safety
                if since:
                    created_str = indicator.get("created")
                    if created_str:
                        try:
                            # OTX date format: ISO format
                            created = datetime.fromisoformat(created_str.replace('Z', '+00:00'))
                            if created < since:
                                continue  # Skip old indicator
                        except (ValueError, TypeError) as e:
                            # If cannot parse, keep for safety (may be new format)
                            logger.debug(f"OTX: Cannot parse created date '{created_str}': {e}, keeping indicator")
                            pass
                    else:
                        # If no created date, keep for safety
                        logger.debug("OTX: Indicator has no created date, keeping")
                
                indicator_type = indicator.get("type", "").lower()
                value = indicator.get("indicator", "")
                
                # Map OTX types to IOC types
                type_mapping = {
                    "ipv4": IOCType.IP,
                    "ipv6": IOCType.IP,
                    "domain": IOCType.DOMAIN,
                    "url": IOCType.URL,
                    "md5": IOCType.HASH_MD5,
                    "sha1": IOCType.HASH_SHA1,
                    "sha256": IOCType.HASH_SHA256,
                    "email": IOCType.EMAIL
                }
                
                ioc_type = type_mapping.get(indicator_type)
                if not ioc_type or not value:
                    continue
                
                # Determine threat type from pulse tags and name
                tags = pulse.get("tags", [])
                pulse_name_lower = pulse_name.lower()
                threat_type = self._determine_threat_type(tags, pulse_name_lower)
                # Ensure threat_type always has a value, never None
                if threat_type is None:
                    threat_type = ThreatType.UNKNOWN
                
                # ✅ FIX: Get confidence from source_metadata if available, don't hardcode
                # OTX doesn't have confidence score in API, so use -1 to mark as unavailable
                confidence = -1.0
                
                # Parse first_seen from created if available
                first_seen = None
                created_str = indicator.get("created")
                if created_str:
                    try:
                        first_seen = datetime.fromisoformat(created_str.replace('Z', '+00:00'))
                    except (ValueError, TypeError):
                        pass
                
                # ✅ FIX: Set references with OTX pulse URL
                references = []
                if pulse_id:
                    references.append(f"https://otx.alienvault.com/pulse/{pulse_id}/")
                pulse_ref = pulse.get("reference", "")
                if pulse_ref:
                    references.append(pulse_ref)
                
                ioc = IOC(
                    value=value,
                    type=ioc_type,
                    threat_type=threat_type,
                    source="alienvault_otx",
                    source_id=f"{pulse_id}_{indicator.get('id', '')}",
                    confidence=confidence,  # Will be set from enrichment if available
                    description=f"OTX Pulse: {pulse_name}",
                    tags=tags,
                    references=references,  # ✅ FIX: Set references with OTX pulse URL
                    first_seen=first_seen,
                    source_metadata={
                        "pulse_id": pulse_id,
                        "created": indicator.get("created"),
                        "title": pulse.get("name", ""),
                        "description": pulse.get("description", ""),
                        "reference": pulse.get("reference", "")  # Keep in source_metadata for backup
                    },
                    enrichment_data={}  # Will be added after enrichment
                )
                
                iocs.append(ioc)
            except Exception as e:
                logger.warning(f"Error parsing indicator from OTX: {e}")
                continue
        
        return iocs
    
    def _determine_threat_type(self, tags: List[str], pulse_name: str = "") -> ThreatType:
        """
        Determine threat type from tags and pulse name
        
        Args:
            tags: List of tags from pulse
            pulse_name: Pulse name (already lowercase)
        
        Returns:
            ThreatType
        """
        tag_lower = [tag.lower() for tag in tags]
        combined_text = " ".join(tag_lower) + " " + pulse_name
        
        # Malware indicators
        malware_keywords = ["malware", "trojan", "virus", "ransomware", "backdoor", "botnet", 
                          "trojan", "adware", "spyware", "rootkit", "keylogger", "stealer"]
        if any(keyword in combined_text for keyword in malware_keywords):
            return ThreatType.MALWARE
        
        # Phishing indicators
        phishing_keywords = ["phishing", "scam", "fraud", "fake", "spoofing"]
        if any(keyword in combined_text for keyword in phishing_keywords):
            return ThreatType.PHISHING
        
        # C2/Command and Control indicators
        c2_keywords = ["c2", "command-and-control", "c&c", "command and control", "command_control",
                      "botnet", "beacon", "cobalt strike", "metasploit"]
        if any(keyword in combined_text for keyword in c2_keywords):
            return ThreatType.C2
        
        # Spam indicators
        spam_keywords = ["spam", "unsolicited", "bulk email"]
        if any(keyword in combined_text for keyword in spam_keywords):
            return ThreatType.SPAM
        
        # Scanning/Probing indicators
        scanning_keywords = ["scan", "probing", "reconnaissance", "enumeration", "bruteforce",
                           "port scan", "network scan"]
        if any(keyword in combined_text for keyword in scanning_keywords):
            return ThreatType.SCANNING
        
        # Exploit indicators
        exploit_keywords = ["exploit", "vulnerability", "cve-", "0day", "zero-day"]
        if any(keyword in combined_text for keyword in exploit_keywords):
            return ThreatType.EXPLOIT
        
        # Default: UNKNOWN
        return ThreatType.UNKNOWN
    
    def _parse_iocs(self, data: dict) -> List[IOC]:
        """Implementation for abstract method (not used in collect)"""
        return []

