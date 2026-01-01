"""
Enricher - Enrich IOC data
"""
import asyncio
import hashlib
import base64
import time
import json
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from pathlib import Path
from loguru import logger

from src.models.ioc import IOC, IOCType
from src.utils.http import HTTPClient
from configs.settings import ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY


class IOCEnricher:
    """Enricher to enrich IOC data with additional information from VirusTotal and AbuseIPDB"""
    
    def __init__(self, vt_confidence_threshold: float = 0.7):
        """
        Initialize enricher
        
        Args:
            vt_confidence_threshold: Confidence threshold for VT enrichment (only enrich if confidence < threshold)
        """
        # AbuseIPDB client (only for IP) - main enrichment source
        self.abuseipdb_client = None
        if ABUSEIPDB_API_KEY:
            self.abuseipdb_client = HTTPClient(
                base_url="https://api.abuseipdb.com/api/v2",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
            )
        
        # VirusTotal client
        self.virustotal_client = None
        self.virustotal_enabled = True  # Flag to track if VT API is still working
        if VIRUSTOTAL_API_KEY:
            self.virustotal_client = HTTPClient(
                base_url="https://www.virustotal.com/api/v3",
                headers={"x-apikey": VIRUSTOTAL_API_KEY}
            )
        else:
            self.virustotal_enabled = False
        
        # Confidence threshold for VT enrichment
        self.vt_confidence_threshold = vt_confidence_threshold
        
        # Rate limiting with Lock to avoid race condition
        self._abuseipdb_lock = asyncio.Lock()
        self._virustotal_lock = asyncio.Lock()
        self._last_abuseipdb_request = 0.0
        self._last_virustotal_request = 0.0
        self.abuseipdb_delay = 0.5  # 2 requests/second
        self.virustotal_delay = 16.0  # ~4 requests/minute (conservative)
        
        # ✅ FIX: Flag to track AbuseIPDB rate limit and skip temporarily
        self._abuseipdb_rate_limited = False
        
        # ✅ FIX: Cache with Lock to avoid race condition
        self._cache_lock = asyncio.Lock()
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._cache_ttl_hours = 24  # Cache for 24 hours
        self._cache_file = Path("results/enrichment_cache.json")
        self._cache_changed = False  # ✅ FIX: Flag to track cache changes, only save when needed
        
        # Load cache from file if exists
        self._load_cache()
    
    def _load_cache(self):
        """Load cache from file if exists"""
        if self._cache_file.exists():
            try:
                with open(self._cache_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # Only load cache that hasn't expired (TTL)
                    now = datetime.now()
                    for key, entry in data.items():
                        cache_time = datetime.fromisoformat(entry.get('cached_at', '2000-01-01'))
                        if now - cache_time < timedelta(hours=self._cache_ttl_hours):
                            self._cache[key] = entry
                    logger.info(f"Loaded {len(self._cache)} valid cache entries from {self._cache_file}")
            except Exception as e:
                logger.warning(f"Cannot load cache from file: {e}")
    
    def _save_cache(self):
        """Save cache to file"""
        try:
            self._cache_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self._cache_file, 'w', encoding='utf-8') as f:
                json.dump(self._cache, f, indent=2, default=str, ensure_ascii=False)
            logger.debug(f"Saved {len(self._cache)} cache entries to {self._cache_file}")
        except Exception as e:
            logger.warning(f"Cannot save cache to file: {e}")
    
    def _get_cache_key(self, service: str, ioc_value: str) -> str:
        """Create cache key for an IOC and service"""
        return f"{service}:{ioc_value.lower()}"
    
    async def _get_from_cache(self, service: str, ioc_value: str) -> Optional[Dict[str, Any]]:
        """
        ✅ FIX: Get data from cache if still valid (with lock)
        
        Args:
            service: Service name (abuseipdb, virustotal)
            ioc_value: IOC value
        
        Returns:
            Cache data or None
        """
        key = self._get_cache_key(service, ioc_value)
        async with self._cache_lock:
            if key in self._cache:
                entry = self._cache[key]
                cache_time = datetime.fromisoformat(entry.get('cached_at', '2000-01-01'))
                if datetime.now() - cache_time < timedelta(hours=self._cache_ttl_hours):
                    logger.debug(f"Cache hit for {service}:{ioc_value}")
                    return entry.get('data')
                else:
                    # Cache expired, delete
                    del self._cache[key]
                    self._cache_changed = True
        return None
    
    async def _save_to_cache(self, service: str, ioc_value: str, data: Dict[str, Any]):
        """
        ✅ FIX: Save data to cache (with lock, don't save immediately)
        
        Args:
            service: Service name (abuseipdb, virustotal)
            ioc_value: IOC value
            data: Data to cache
        
        ⚠️ NOTE: Don't save immediately to avoid blocking, only set flag _cache_changed
        Cache will be saved when batch ends (enrich_batch)
        """
        key = self._get_cache_key(service, ioc_value)
        async with self._cache_lock:
            self._cache[key] = {
                'data': data,
                'cached_at': datetime.now().isoformat()
            }
            self._cache_changed = True
            # ✅ FIX: Don't save immediately, only set flag to save after batch completes
    
    def _count_sources_for_domain(self, domain_value: str, iocs_batch: List[IOC]) -> int:
        """
        Count number of different sources for a domain in batch
        
        Uses sources list (after merge) instead of just checking single source
        
        Args:
            domain_value: Domain value to check
            iocs_batch: List of IOCs in batch
        
        Returns:
            Number of different sources
        """
        # Find IOC matching domain
        for ioc in iocs_batch:
            if ioc.type == IOCType.DOMAIN and ioc.value.lower() == domain_value.lower():
                # Use sources list if available (after merge), fallback to source
                if hasattr(ioc, 'sources') and ioc.sources:
                    return len(ioc.sources)
                else:
                    # Backward compatibility: if no sources list, use source
                    return 1 if ioc.source else 0
        return 0
    
    async def enrich(self, ioc: IOC, iocs_batch: Optional[List[IOC]] = None) -> IOC:
        """
        Enrich an IOC with additional information
        
        Args:
            ioc: IOC to enrich
            iocs_batch: List of IOCs in batch (to check domain appears in multiple sources)
        
        Returns:
            Enriched IOC
        """
        try:
            # Initialize enrichment_data if not exists
            if not ioc.enrichment_data:
                ioc.enrichment_data = {}
            
            # Enrich with AbuseIPDB (only for IP) - main enrichment source
            # ✅ FIX: If IOC from AbuseIPDB, copy source_metadata to enrichment_data for complete data
            # If IOC from other source, call API to enrich
            if ioc.type == IOCType.IP:
                if ioc.source and ioc.source.lower() == "abuseipdb":
                    # IOC already from AbuseIPDB → copy source_metadata to enrichment_data
                    # To have complete data in enrichment_data (totalReports, lastReportedAt, etc.)
                    if ioc.source_metadata and "abuseConfidenceScore" in ioc.source_metadata:
                        if "abuseipdb" not in ioc.enrichment_data:
                            ioc.enrichment_data["abuseipdb"] = {}
                        
                        # Copy fields from source_metadata to enrichment_data
                        abuse_score = ioc.source_metadata.get("abuseConfidenceScore", 0)
                        ioc.enrichment_data["abuseipdb"]["abuseConfidencePercentage"] = abuse_score
                        
                        # ✅ FIX: Get confidence from source_metadata if available
                        if abuse_score > 0:
                            ioc.confidence = abuse_score / 100.0
                        
                        # Copy other fields if available
                        if "countryCode" in ioc.source_metadata:
                            ioc.enrichment_data["abuseipdb"]["countryCode"] = ioc.source_metadata["countryCode"]
                        if "totalReports" in ioc.source_metadata:
                            ioc.enrichment_data["abuseipdb"]["totalReports"] = ioc.source_metadata["totalReports"]
                        if "lastReportedAt" in ioc.source_metadata:
                            ioc.enrichment_data["abuseipdb"]["lastReportedAt"] = ioc.source_metadata["lastReportedAt"]
                        
                        logger.debug(f"Copied AbuseIPDB source_metadata to enrichment_data for {ioc.value} (IOC from AbuseIPDB)")
                elif self.abuseipdb_client:
                    # ✅ FIX: Check rate limit flag before enriching
                    if self._abuseipdb_rate_limited:
                        logger.debug(f"Skipping AbuseIPDB enrichment for {ioc.value} (rate limited in this run)")
                    else:
                        # IOC from other source → call API to enrich
                        await self._enrich_with_abuseipdb(ioc)
                else:
                    logger.debug(f"Skipping AbuseIPDB enrichment for {ioc.value} (no client)")
            else:
                type_str = ioc.type.value if hasattr(ioc.type, 'value') else str(ioc.type)
                logger.debug(f"Skipping AbuseIPDB enrichment for {ioc.value} (not IP, type={type_str})")
            
            # Enrich with VirusTotal
            # New logic: Prioritize enriching important IOCs (hash, domain, IP with high confidence)
            # Instead of only enriching weak IOCs as before
            is_hash = ioc.type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]
            is_domain = ioc.type == IOCType.DOMAIN
            is_ip = ioc.type == IOCType.IP
            
            # Hash: always enrich (most important)
            # Domain: enrich all (removed source_count >= 2 condition)
            # URL: enrich all (✅ FIX: added support)
            # IP: enrich if high confidence (>= threshold) OR no confidence (-1)
            # IP with confidence = -1 (no score) still needs enrichment to verify
            is_url = ioc.type == IOCType.URL
            should_enrich_vt = (
                is_hash or  # Hash always enrich
                is_domain or  # Domain enrich all
                is_url or  # URL enrich all (✅ FIX: added support)
                (is_ip and (ioc.confidence >= self.vt_confidence_threshold or ioc.confidence < 0))  # IP with high confidence OR no score (-1)
            )
            
            if not self.virustotal_client:
                logger.debug(f"Skipping VirusTotal enrichment for {ioc.value} (no client)")
            elif not self.virustotal_enabled:
                logger.debug(f"Skipping VirusTotal enrichment for {ioc.value} (API key disabled due to 403/401 error)")
            elif not should_enrich_vt:
                logger.debug(f"Skipping VirusTotal enrichment for {ioc.value} (does not meet condition: type={ioc.type}, confidence={ioc.confidence:.2f})")
            else:
                # Enrich VT cho HASH, DOMAIN, URL, và IP (với điều kiện)
                if is_hash:
                    # Enrich tất cả HASH (quan trọng nhất)
                    await self._enrich_with_virustotal(ioc, endpoint=f"/files/{ioc.value}", field_map={
                        "harmless": "harmless",
                        "malicious": "malicious",
                        "suspicious": "suspicious",
                        "undetected": "undetected",
                        "reputation": "reputation",
                        "last_analysis_date": "last_analysis_date",
                        "type_description": "type_description",
                        "size": "size",
                        "names": "names"
                    })
                elif is_domain:
                    # Enrich tất cả DOMAIN
                    await self._enrich_with_virustotal(ioc, endpoint=f"/domains/{ioc.value}", field_map={
                        "harmless": "harmless",
                        "malicious": "malicious",
                        "suspicious": "suspicious",
                        "undetected": "undetected",
                        "reputation": "reputation",
                        "last_analysis_date": "last_analysis_date",
                        "categories": "categories",
                        "tags": "tags"
                    })
                    # ✅ FIX: Sử dụng domain multi-source logic cho confidence boost
                    if iocs_batch:
                        domain_sources = self._count_sources_for_domain(ioc.value, iocs_batch)
                        if domain_sources >= 3:
                            # Domain xuất hiện từ 3+ nguồn → boost confidence
                            ioc.confidence = min(ioc.confidence + 0.1, 1.0)
                            logger.debug(f"Domain {ioc.value} has {domain_sources} sources → confidence boost +0.1")
                    logger.debug(f"Enrich VT domain {ioc.value}")
                elif ioc.type == IOCType.URL:
                    # ✅ FIX: Thêm URL enrichment support
                    url_id = self._virustotal_url_id(ioc.value)
                    await self._enrich_with_virustotal(ioc, endpoint=f"/urls/{url_id}", field_map={
                        "harmless": "harmless",
                        "malicious": "malicious",
                        "suspicious": "suspicious",
                        "undetected": "undetected",
                        "last_analysis_date": "last_analysis_date",
                        "title": "title",
                        "categories": "categories"
                    })
                    logger.debug(f"Enrich VT URL {ioc.value}")
                elif is_ip:
                    # Enrich IP có confidence cao (IoC quan trọng cần verify)
                    await self._enrich_with_virustotal(ioc, endpoint=f"/ip_addresses/{ioc.value}", field_map={
                        "harmless": "harmless",
                        "malicious": "malicious",
                        "suspicious": "suspicious",
                        "undetected": "undetected",
                        "reputation": "reputation",
                        "as_owner": "as_owner",
                        "asn": "asn",
                        "country": "country",
                        "last_analysis_date": "last_analysis_date"
                    })
                    logger.debug(f"Enrich VT IP {ioc.value} (confidence={ioc.confidence:.2f})")
                else:
                    type_str = ioc.type.value if hasattr(ioc.type, 'value') else str(ioc.type)
                    logger.debug(f"Skipping VirusTotal enrichment for {ioc.value} (type={type_str} not supported)")
            
            # ✅ FIX: Merge enrichment data into source_metadata (totalReports, last_seen, etc.)
            self._merge_enrichment_to_source_metadata(ioc)
            
            # Log enrichment results
            if ioc.enrichment_data:
                # ✅ FIX: Check if abuseipdb has data (not empty dict)
                has_abuse = (
                    "abuseipdb" in ioc.enrichment_data and 
                    ioc.enrichment_data["abuseipdb"] and 
                    len(ioc.enrichment_data["abuseipdb"]) > 0
                )
                # ✅ FIX: Check if virustotal has data (not empty dict)
                has_vt = (
                    "virustotal" in ioc.enrichment_data and 
                    ioc.enrichment_data["virustotal"] and 
                    len(ioc.enrichment_data["virustotal"]) > 0
                )
                if has_abuse or has_vt:
                    # ✅ FIX: Avoid format error when logging dict - use repr() or just log boolean
                    logger.info("Enrichment completed for {}: abuseipdb={}, virustotal={}", 
                               ioc.value, has_abuse, has_vt)
                else:
                    logger.warning(f"Enrichment data empty for {ioc.value} after enrichment!")
            else:
                logger.warning(f"Enrichment data None/empty for {ioc.value}!")
            
            return ioc
        except Exception as e:
            logger.warning(f"Error enriching IOC {ioc.value}: {e}", exc_info=True)
            return ioc
    
    async def _rate_limit_abuseipdb(self):
        """Rate limiting for AbuseIPDB with Lock to avoid race condition"""
        async with self._abuseipdb_lock:
            elapsed = time.time() - self._last_abuseipdb_request
            if elapsed < self.abuseipdb_delay:
                await asyncio.sleep(self.abuseipdb_delay - elapsed)
            self._last_abuseipdb_request = time.time()
    
    async def _rate_limit_virustotal(self):
        """Rate limiting for VirusTotal with Lock to avoid race condition"""
        async with self._virustotal_lock:
            elapsed = time.time() - self._last_virustotal_request
            if elapsed < self.virustotal_delay:
                await asyncio.sleep(self.virustotal_delay - elapsed)
            self._last_virustotal_request = time.time()
    
    async def _enrich_with_abuseipdb(self, ioc: IOC):
        """Enrich IP với AbuseIPDB"""
        # Check cache trước
        cached_data = self._get_from_cache("abuseipdb", ioc.value)
        if cached_data:
            if "abuseipdb" not in ioc.enrichment_data:
                ioc.enrichment_data["abuseipdb"] = {}
            ioc.enrichment_data["abuseipdb"].update(cached_data)
            
            # ✅ FIX: Luôn lấy confidence từ enrichment nếu có (không chỉ khi cao hơn)
            abuse_confidence = cached_data.get("abuseConfidencePercentage", 0) / 100.0
            if abuse_confidence > 0:
                ioc.confidence = abuse_confidence
            logger.debug(f"Using cached AbuseIPDB data for {ioc.value}")
            return
        
        await self._rate_limit_abuseipdb()
        try:
            response = await self.abuseipdb_client.get(
                "/check",
                params={
                    "ipAddress": ioc.value,
                    "maxAgeInDays": 90,
                    "verbose": ""
                }
            )
            data = response.json()
            
            if "data" in data:
                abuse_data = data["data"]
                
                # Update enrichment_data
                if "abuseipdb" not in ioc.enrichment_data:
                    ioc.enrichment_data["abuseipdb"] = {}
                
                # Only update fields with values (not None)
                update_data = {
                    "abuseConfidencePercentage": abuse_data.get("abuseConfidencePercentage", 0),
                    "usageType": abuse_data.get("usageType"),
                    "isp": abuse_data.get("isp"),
                    "domain": abuse_data.get("domain"),
                    "countryCode": abuse_data.get("countryCode"),
                    "totalReports": abuse_data.get("totalReports", 0),
                    "numDistinctUsers": abuse_data.get("numDistinctUsers", 0),
                    "lastReportedAt": abuse_data.get("lastReportedAt")
                }
                
                # Log for debug if domain is in response
                if "domain" in abuse_data:
                    domain_value = abuse_data.get("domain")
                    logger.debug(f"AbuseIPDB domain for {ioc.value}: {domain_value} (type: {type(domain_value).__name__})")
                
                # Only update fields with values (not None) to avoid overwriting existing values
                for key, value in update_data.items():
                    if value is not None:
                        ioc.enrichment_data["abuseipdb"][key] = value
                
                # ✅ FIX: Save to cache (async with lock)
                await self._save_to_cache("abuseipdb", ioc.value, update_data)
                
                # ✅ FIX: Always get confidence from enrichment if available (not only when higher)
                abuse_confidence = abuse_data.get("abuseConfidencePercentage", 0) / 100.0
                if abuse_confidence > 0:
                    ioc.confidence = abuse_confidence
                
                logger.info(f"Enriched {ioc.value} with AbuseIPDB: {abuse_confidence*100:.1f}% confidence")
        except Exception as e:
            # Log for debug - could be expired API key, rate limit, etc.
            error_msg = str(e)
            # ✅ FIX: Detect rate limit (429) and temporarily disable AbuseIPDB enrichment
            if "429" in error_msg or "Too Many Requests" in error_msg:
                async with self._abuseipdb_lock:
                    if not self._abuseipdb_rate_limited:
                        self._abuseipdb_rate_limited = True
                        logger.warning(f"AbuseIPDB rate limit (429) detected. Will skip AbuseIPDB enrichment for remaining IOCs in this run to avoid API key lockout.")
            if "403" in error_msg or "401" in error_msg or "429" in error_msg:
                logger.warning(f"Cannot enrich {ioc.value} with AbuseIPDB: {error_msg} (may have exhausted API quota or invalid key)")
            else:
                logger.debug(f"Cannot enrich {ioc.value} with AbuseIPDB: {e}")
    
    async def _enrich_with_virustotal(self, ioc: IOC, endpoint: str, field_map: Dict[str, str]):
        """
        ✅ REFACTOR: Unified VirusTotal enrichment function
        
        Replaces 4 separate functions (_enrich_with_virustotal_*) with 1 common function
        to avoid duplicate logic and easier maintenance.
        
        Args:
            ioc: IOC to enrich
            endpoint: VT API endpoint (e.g.: "/ip_addresses/1.2.3.4", "/domains/example.com")
            field_map: Mapping from VT field names to enrichment_data keys
        """
        # ✅ FIX: Check cache trước (async với lock)
        cached_data = await self._get_from_cache("virustotal", ioc.value)
        if cached_data:
            # ✅ FIX: Chuẩn hóa cache format - parse từ standardized cache
            self._apply_vt_cache(ioc, cached_data)
            logger.debug(f"Using cached VirusTotal data for {ioc.value}")
            return
        
        await self._rate_limit_virustotal()
        try:
            response = await self.virustotal_client.get(endpoint)
            data = response.json()
            
            if "data" not in data:
                logger.debug(f"VirusTotal response has no 'data' for {ioc.value}")
                return
            
            vt_data = data["data"]
            attributes = vt_data.get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            
            # ✅ FIX: Parse stats and apply enrichment
            self._apply_vt_enrichment(ioc, attributes, stats, field_map)
            
            # ✅ FIX: Always get confidence from VirusTotal if available (not only when low)
            confidence_hint = self._calculate_vt_confidence_hint(stats)
            if confidence_hint is not None:
                # Save confidence_hint to enrichment_data
                if "virustotal" not in ioc.enrichment_data:
                    ioc.enrichment_data["virustotal"] = {}
                ioc.enrichment_data["virustotal"]["confidence_hint"] = confidence_hint
                
                # ✅ FIX: Prioritize getting confidence from enrichment if available
                # If no confidence from AbuseIPDB (<= 0) or VT confidence is higher, use VT
                if ioc.confidence <= 0.0 or confidence_hint > ioc.confidence:
                    ioc.confidence = min(confidence_hint, 0.95)  # Cap at 0.95 to avoid overconfidence
                    logger.debug(f"Updated confidence from VT: {ioc.confidence:.2f} (hint={confidence_hint:.2f})")
            
            # ✅ FIX: Standardize cache format
            cache_data = self._standardize_vt_cache(attributes, stats, confidence_hint)
            await self._save_to_cache("virustotal", ioc.value, cache_data)
                
            logger.info(f"Enriched {ioc.value} with VirusTotal: {stats.get('malicious', 0)}/{sum(stats.values()) if stats else 0} malicious")
            
        except Exception as e:
            self._handle_vt_error(ioc, e)
    
    def _apply_vt_cache(self, ioc: IOC, cached_data: Dict[str, Any]):
        """
        ✅ FIX: Apply standardized cache format (với backward compatibility)
        
        Hỗ trợ cả format cũ (flat) và format mới (standardized):
        - Format cũ: { "harmless": 0, "malicious": 5, ... }
        - Format mới: { "stats": {...}, "meta": {...}, "confidence_hint": 0.82 }
        
        Args:
            ioc: IOC cần apply cache
            cached_data: Cached data (có thể là format cũ hoặc mới)
        """
        if "virustotal" not in ioc.enrichment_data:
            ioc.enrichment_data["virustotal"] = {}
        
        # ✅ FIX: Backward compatibility - detect format cũ
        if "stats" in cached_data:
            # Format mới (standardized)
            stats = cached_data.get("stats", {})
            if stats:
                ioc.enrichment_data["virustotal"]["harmless"] = stats.get("harmless", 0)
                ioc.enrichment_data["virustotal"]["malicious"] = stats.get("malicious", 0)
                ioc.enrichment_data["virustotal"]["suspicious"] = stats.get("suspicious", 0)
                ioc.enrichment_data["virustotal"]["undetected"] = stats.get("undetected", 0)
                ioc.enrichment_data["virustotal"]["last_analysis_stats"] = stats
            
            # Apply meta fields
            meta = cached_data.get("meta", {})
            for key, value in meta.items():
                if value is not None:
                    ioc.enrichment_data["virustotal"][key] = value
        elif "last_analysis_stats" in cached_data or "harmless" in cached_data:
            # Format cũ (flat) - backward compatibility
            stats = cached_data.get("last_analysis_stats", {})
            if not stats and "harmless" in cached_data:
                # Reconstruct stats từ flat format
                stats = {
                    "harmless": cached_data.get("harmless", 0),
                    "malicious": cached_data.get("malicious", 0),
                    "suspicious": cached_data.get("suspicious", 0),
                    "undetected": cached_data.get("undetected", 0)
                }
            
            if stats:
                ioc.enrichment_data["virustotal"]["harmless"] = stats.get("harmless", 0)
                ioc.enrichment_data["virustotal"]["malicious"] = stats.get("malicious", 0)
                ioc.enrichment_data["virustotal"]["suspicious"] = stats.get("suspicious", 0)
                ioc.enrichment_data["virustotal"]["undetected"] = stats.get("undetected", 0)
                ioc.enrichment_data["virustotal"]["last_analysis_stats"] = stats
            
            # Apply các fields khác từ format cũ
            for key in ["reputation", "last_analysis_date", "categories", "tags", "as_owner", 
                       "asn", "country", "type_description", "size", "title", "names"]:
                if key in cached_data:
                    value = cached_data[key]
                    if value is not None:
                        ioc.enrichment_data["virustotal"][key] = value
        else:
            # Fallback: apply trực tiếp (nếu không match format nào)
            for key, value in cached_data.items():
                if value is not None and key not in ["stats", "meta", "confidence_hint"]:
                    ioc.enrichment_data["virustotal"][key] = value
        
        # ✅ FIX: Apply confidence_hint (nếu có trong format mới)
        confidence_hint = cached_data.get("confidence_hint")
        if confidence_hint is not None:
            ioc.enrichment_data["virustotal"]["confidence_hint"] = confidence_hint
            # Luôn lấy confidence từ enrichment nếu có (không chỉ khi cao hơn)
            # ✅ FIX: Bao gồm cả confidence = -1 (không có score)
            if ioc.confidence <= 0.0 or confidence_hint > ioc.confidence:
                ioc.confidence = min(confidence_hint, 0.95)
        elif "last_analysis_stats" in cached_data or "harmless" in cached_data:
            # Format cũ: tính confidence_hint từ stats
            stats = cached_data.get("last_analysis_stats", {})
            if not stats and "harmless" in cached_data:
                stats = {
                    "harmless": cached_data.get("harmless", 0),
                    "malicious": cached_data.get("malicious", 0),
                    "suspicious": cached_data.get("suspicious", 0),
                    "undetected": cached_data.get("undetected", 0)
                }
            if stats:
                confidence_hint = self._calculate_vt_confidence_hint(stats)
                if confidence_hint is not None:
                    ioc.enrichment_data["virustotal"]["confidence_hint"] = confidence_hint
                    # Luôn lấy confidence từ enrichment nếu có (không chỉ khi cao hơn)
                    # ✅ FIX: Bao gồm cả confidence = -1 (không có score)
                    if ioc.confidence <= 0.0 or confidence_hint > ioc.confidence:
                        ioc.confidence = min(confidence_hint, 0.95)
    
    def _apply_vt_enrichment(self, ioc: IOC, attributes: Dict[str, Any], stats: Dict[str, int], field_map: Dict[str, str]):
        """
        ✅ REFACTOR: Apply VT enrichment data từ attributes
        
        Args:
            ioc: IOC cần enrich
            attributes: VT attributes dict
            stats: VT last_analysis_stats
            field_map: Mapping từ VT field names sang enrichment_data keys
        """
        if "virustotal" not in ioc.enrichment_data:
            ioc.enrichment_data["virustotal"] = {}
        
        # Apply stats
        if stats:
            ioc.enrichment_data["virustotal"]["harmless"] = stats.get("harmless", 0)
            ioc.enrichment_data["virustotal"]["malicious"] = stats.get("malicious", 0)
            ioc.enrichment_data["virustotal"]["suspicious"] = stats.get("suspicious", 0)
            ioc.enrichment_data["virustotal"]["undetected"] = stats.get("undetected", 0)
            ioc.enrichment_data["virustotal"]["last_analysis_stats"] = stats
        
        # Apply mapped fields
        for vt_key, enrichment_key in field_map.items():
            value = attributes.get(vt_key)
            if value is not None:
                # Special handling cho names (chỉ lấy 5 đầu)
                if vt_key == "names" and isinstance(value, list):
                    value = value[:5]
                ioc.enrichment_data["virustotal"][enrichment_key] = value
    
    def _calculate_vt_confidence_hint(self, stats: Dict[str, int]) -> Optional[float]:
        """
        ✅ FIX: Tính confidence_hint từ VT stats (không overwrite trực tiếp)
        
        Args:
            stats: VT last_analysis_stats
        
        Returns:
            Confidence hint (0.0-1.0) hoặc None nếu không đủ dữ liệu
        """
        if not stats:
            return None
        
        malicious = stats.get("malicious", 0)
        harmless = stats.get("harmless", 0)
        total = sum(stats.values())
        
        # Chỉ tính confidence khi có đủ dữ liệu (total > 5) và dùng malicious/(malicious+harmless)
        if total > 5 and (malicious + harmless) > 0:
            # Dùng malicious/(malicious+harmless) thay vì malicious/total để tránh false positive
            malicious_ratio = malicious / (malicious + harmless)
            return malicious_ratio
        
        return None
    
    def _standardize_vt_cache(self, attributes: Dict[str, Any], stats: Dict[str, int], confidence_hint: Optional[float]) -> Dict[str, Any]:
        """
        ✅ FIX: Chuẩn hóa cache format cho VT
        
        Format chuẩn:
        {
            "stats": {...},
            "meta": {...},
            "confidence_hint": 0.82
        }
        
        Args:
            attributes: VT attributes
            stats: VT last_analysis_stats
            confidence_hint: Calculated confidence hint
        
        Returns:
            Standardized cache data
        """
        cache_data = {
            "stats": stats.copy() if stats else {},
            "meta": {}
        }
        
        # Copy các meta fields (không phải stats)
        meta_fields = ["reputation", "last_analysis_date", "categories", "tags", "as_owner", "asn", 
                      "country", "type_description", "size", "title", "names"]
        for field in meta_fields:
            if field in attributes:
                value = attributes[field]
                # Special handling cho names
                if field == "names" and isinstance(value, list):
                    value = value[:5]
                cache_data["meta"][field] = value
        
        if confidence_hint is not None:
            cache_data["confidence_hint"] = confidence_hint
        
        return cache_data
    
    def _handle_vt_error(self, ioc: IOC, error: Exception):
        """
        ✅ REFACTOR: Unified error handling cho VT
        
        Args:
            ioc: IOC đang được enrich
            error: Exception từ VT API call
        """
        error_str = str(error).lower()
        
        if "429" in error_str or "rate limit" in error_str or "too many requests" in error_str:
            # Rate limit: log warning và skip IOC này, nhưng tiếp tục với IOC khác
            logger.warning(f"VirusTotal rate limit (429) cho {ioc.value}. Skip IOC nay nhung tiep tuc voi IOC khac.")
            # Tăng delay để tránh rate limit tiếp theo
            self.virustotal_delay = min(self.virustotal_delay * 1.5, 60.0)  # Tăng delay, max 60s
        elif "403" in error_str or "forbidden" in error_str:
            # ✅ FIX: 403 = hết quota/hết hạn → disable VT để tránh lãng phí thời gian
            logger.warning(f"VirusTotal 403 Forbidden for {ioc.value} - may have exhausted quota or API key expired. Disable VT enrichment.")
            self.virustotal_enabled = False  # Disable to avoid retrying
        elif "401" in error_str or "unauthorized" in error_str:
            # ✅ FIX: 401 = unauthorized → disable VT to avoid wasting time
            logger.warning(f"VirusTotal 401 Unauthorized for {ioc.value} - API key invalid. Disable VT enrichment.")
            self.virustotal_enabled = False  # Disable to avoid retrying
        elif "404" in error_str or "not found" in error_str:
            # 404: IOC not in VT database - this is normal, log info for awareness
            logger.info(f"VirusTotal 404 Not Found for {ioc.value[:50]}... (IOC not in VT database - normal)")
        else:
            logger.debug(f"Cannot enrich {ioc.value} with VirusTotal: {error}")
    
    def _merge_enrichment_to_source_metadata(self, ioc: IOC):
        """
        ✅ FIX: Merge dữ liệu từ enrichment vào source_metadata
        
        Mục đích: Đưa các giá trị quan trọng từ enrichment (như totalReports) 
        vào source_metadata để dễ truy cập và hiển thị.
        
        Args:
            ioc: IOC đã được enrich
        """
        if not ioc.enrichment_data:
            return
        
        # ✅ FIX: Merge totalReports từ AbuseIPDB enrichment vào source_metadata
        if "abuseipdb" in ioc.enrichment_data:
            abuse_data = ioc.enrichment_data["abuseipdb"]
            if abuse_data:
                # Merge totalReports (nếu có và > 0)
                total_reports = abuse_data.get("totalReports")
                if total_reports is not None and total_reports > 0:
                    # Chỉ update nếu source_metadata.totalReports = 0 hoặc không có
                    if not ioc.source_metadata.get("totalReports") or ioc.source_metadata.get("totalReports") == 0:
                        ioc.source_metadata["totalReports"] = total_reports
                        logger.debug(f"Merged totalReports={total_reports} tu enrichment vao source_metadata cho {ioc.value}")
                
                # ✅ FIX: Update last_seen từ lastReportedAt nếu có
                last_reported = abuse_data.get("lastReportedAt")
                if last_reported:
                    try:
                        last_seen = datetime.fromisoformat(last_reported.replace('Z', '+00:00'))
                        # Chỉ update nếu chưa có last_seen hoặc last_seen mới hơn
                        if not ioc.last_seen or last_seen > ioc.last_seen:
                            ioc.last_seen = last_seen
                            logger.debug(f"Updated last_seen={last_seen} tu enrichment cho {ioc.value}")
                    except (ValueError, TypeError) as e:
                        logger.debug(f"Khong the parse lastReportedAt '{last_reported}' tu enrichment: {e}")
                
                # ✅ FIX: Merge tags từ enrichment (country, usageType, etc.)
                country_code = abuse_data.get("countryCode")
                usage_type = abuse_data.get("usageType")
                if country_code and f"country:{country_code}" not in ioc.tags:
                    ioc.tags.append(f"country:{country_code}")
                if usage_type and f"usage:{usage_type}" not in ioc.tags:
                    ioc.tags.append(f"usage:{usage_type}")
        
        # ✅ FIX: Nếu IOC từ AbuseIPDB nhưng chưa có enrichment_data, copy từ source_metadata
        if ioc.type == IOCType.IP and ioc.source and ioc.source.lower() == "abuseipdb":
            if not ioc.enrichment_data.get("abuseipdb") and ioc.source_metadata:
                # Copy từ source_metadata sang enrichment_data để có dữ liệu đầy đủ
                if "abuseipdb" not in ioc.enrichment_data:
                    ioc.enrichment_data["abuseipdb"] = {}
                
                # Copy các field từ source_metadata
                if "abuseConfidenceScore" in ioc.source_metadata:
                    ioc.enrichment_data["abuseipdb"]["abuseConfidencePercentage"] = ioc.source_metadata["abuseConfidenceScore"]
                if "countryCode" in ioc.source_metadata:
                    ioc.enrichment_data["abuseipdb"]["countryCode"] = ioc.source_metadata["countryCode"]
                if "totalReports" in ioc.source_metadata:
                    ioc.enrichment_data["abuseipdb"]["totalReports"] = ioc.source_metadata["totalReports"]
                if "lastReportedAt" in ioc.source_metadata:
                    ioc.enrichment_data["abuseipdb"]["lastReportedAt"] = ioc.source_metadata["lastReportedAt"]
    
    # ❌ REMOVED: Các functions cũ đã được thay thế bởi _enrich_with_virustotal() unified function
    # - _enrich_with_virustotal_ip()
    # - _enrich_with_virustotal_domain()
    # - _enrich_with_virustotal_url()
    # - _enrich_with_virustotal_hash()
    #
    # ✅ REFACTOR: Tất cả logic đã được consolidate vào:
    # - _enrich_with_virustotal() - unified enrichment function
    # - _apply_vt_cache() - standardized cache application
    # - _apply_vt_enrichment() - standardized enrichment application
    # - _calculate_vt_confidence_hint() - confidence calculation
    # - _standardize_vt_cache() - cache format standardization
    # - _handle_vt_error() - unified error handling
    
    @staticmethod
    def _virustotal_url_id(url: str) -> str:
        """
        ✅ FIX: Tạo URL ID cho VirusTotal API v3
        
        VirusTotal v3 hỗ trợ 2 cách:
        1. SHA256 của canonicalized URL (phức tạp)
        2. Base64 encoded URL without padding (đơn giản, được recommend)
        
        Chúng ta dùng cách 2: base64.urlsafe_b64encode và strip padding "="
        
        Args:
            url: URL cần encode
        
        Returns:
            Base64 encoded URL ID (không có padding)
        """
        # ✅ FIX: Dùng base64 trực tiếp (không cần SHA256) - đơn giản hơn
        # VirusTotal sẽ tự canonicalize URL server-side
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        return url_id
    
    async def enrich_batch(self, iocs: List[IOC], max_items: Optional[int] = None, sequential: bool = True) -> List[IOC]:
        """
        Làm giàu một batch IOC (async)
        
        Args:
            iocs: List các IOC
            max_items: Giới hạn số lượng IOC cần enrich (None = tất cả)
            sequential: Nếu True, enrich tuần tự để đảm bảo rate limiting (khuyến nghị)
        
        ✅ FIX: Reset rate limit flag khi bắt đầu batch mới
        
        Returns:
            List các IOC đã được làm giàu
        """
        # ✅ FIX: Reset rate limit flag khi bắt đầu batch mới
        self._abuseipdb_rate_limited = False
        
        if max_items:
            to_enrich = iocs[:max_items]
            logger.info(f"Enriching {len(to_enrich)}/{len(iocs)} IoCs")
        else:
            to_enrich = iocs
        
        if sequential:
            # Enrich tuần tự để đảm bảo rate limiting
            enriched = []
            for ioc in to_enrich:
                try:
                    # Pass to_enrich để check multiple sources cho domain
                    enriched_ioc = await self.enrich(ioc, iocs_batch=to_enrich)
                    enriched.append(enriched_ioc)
                except Exception as e:
                    logger.warning(f"Loi khi enrich {ioc.value}: {e}")
                    enriched.append(ioc)
        else:
            # Enrich song song (có thể bị rate limit)
            # Pass to_enrich để check multiple sources cho domain
            tasks = [self.enrich(ioc, iocs_batch=to_enrich) for ioc in to_enrich]
            enriched_list = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Xử lý kết quả, giữ lại IOC gốc nếu có lỗi
            enriched = []
            for i, enriched_ioc in enumerate(enriched_list):
                if isinstance(enriched_ioc, Exception):
                    logger.warning(f"Loi khi enrich {to_enrich[i].value}: {enriched_ioc}")
                    enriched.append(to_enrich[i])
                else:
                    enriched.append(enriched_ioc)
        
        # Giữ lại các IOC không được enrich
        if max_items and len(iocs) > max_items:
            enriched.extend(iocs[max_items:])
        
        # Lưu cache khi kết thúc batch
        self._save_cache()
        
        return enriched
