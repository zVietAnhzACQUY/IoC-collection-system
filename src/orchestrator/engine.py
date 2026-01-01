"""
Orchestrator Engine - Orchestrates the entire IOC collection and processing workflow
"""
import asyncio
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
import json
from pathlib import Path

from src.models.ioc import IOC, IOCType, CollectionResult, ProcessingResult
from src.collectors import (
    AbuseIPDBCollector, AlienVaultOTXCollector, URLHausCollector,
    MalwareBazaarCollector
)
from src.processors import (
    IOCNormalizer, IOCValidator, IOCDeduplicator, WhitelistFilter, IOCEnricher
)
from src.labeling.threat_labeler import ThreatLabeler
from src.storage import PostgreSQLStorage, MISPStorage
from src.utils.logger import get_logger, PipelineStage
from configs.settings import (
    COLLECTIONS_DIR, RAW_DATA_DIR, MAX_RETRIES,
    COLLECTION_INTERVAL_HOURS
)


class IoCCollectionEngine:
    """Main engine to orchestrate IOC collection and processing"""
    
    def __init__(self):
        """Initialize engine - do not initialize DB/MISP to avoid blocking startup"""
        # Lazy loading - only initialize when needed
        self._postgres_storage = None
        self._misp_storage = None
        
        self.log = get_logger(component="engine")
        
        self.collectors = self._initialize_collectors()
        self.normalizer = IOCNormalizer()
        self.validator = IOCValidator()
        self.deduplicator = IOCDeduplicator()
        self.whitelist_filter = WhitelistFilter()
        self.enricher = IOCEnricher()
        self.labeler = ThreatLabeler()
    
    @property
    def postgres_storage(self) -> Optional[PostgreSQLStorage]:
        """Lazy init PostgreSQL - only initialize on first access"""
        if self._postgres_storage is None:
            try:
                self._postgres_storage = PostgreSQLStorage()
                self.log.info("PostgreSQL connection successful")
            except Exception as e:
                self.log.warning(f"Cannot connect to PostgreSQL: {e}")
                self._postgres_storage = False  # Mark as attempted and failed
        return self._postgres_storage if self._postgres_storage is not False else None
    
    @property
    def misp_storage(self) -> Optional[MISPStorage]:
        """Lazy init MISP - only initialize on first access"""
        if self._misp_storage is None:
            try:
                misp = MISPStorage()
                if misp.misp is not None:
                    self._misp_storage = misp
                    self.log.info("MISP connection successful")
                else:
                    self.log.warning("MISP not available (misp object is None)")
                    self._misp_storage = False
            except Exception as e:
                self.log.warning(f"Cannot connect to MISP: {e}")
                self._misp_storage = False  # Mark as attempted and failed
        return self._misp_storage if self._misp_storage is not False else None
    
    def _initialize_collectors(self) -> List:
        """Initialize collectors"""
        collectors = []
        
        try:
            collectors.append(AbuseIPDBCollector())
        except Exception as e:
            self.log.warning(f"Cannot initialize AbuseIPDB collector: {e}")
        
        try:
            collectors.append(AlienVaultOTXCollector())
        except Exception as e:
            self.log.warning(f"Cannot initialize OTX collector: {e}")
        
        try:
            collectors.append(URLHausCollector())
        except Exception as e:
            self.log.warning(f"Cannot initialize URLHaus collector: {e}")
        
        try:
            collectors.append(MalwareBazaarCollector())
        except Exception as e:
            self.log.warning(f"Cannot initialize MalwareBazaar collector: {e}")
        
        return collectors
    
    async def collect_all(self, limit_per_collector: Optional[int] = 1000, state_manager=None) -> List[IOC]:
        """
        Collect IOCs from all sources
        
        Args:
            limit_per_collector: Limit number of IOCs per collector
            state_manager: StateManager to get last_collection time (optional)
        
        Returns:
            List of all collected IOCs
        """
        log = get_logger(component="engine", stage=PipelineStage.COLLECT)
        log.info(f"Starting collection from {len(self.collectors)} sources")
        
        # Calculate since = last 7 days
        since = datetime.now() - timedelta(days=7)
        log.info(f"Getting IOCs from last 7 days (before {since})")
        
        # Collect in parallel from all sources with since = 7 days
        tasks = []
        for collector in self.collectors:
            tasks.append(collector.collect_with_result(limit=limit_per_collector, since=since))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        all_iocs = []
        collection_results = []
        
        for result in results:
            if isinstance(result, Exception):
                log.error(f"Error during collection: {result}")
                continue
            
            if isinstance(result, CollectionResult):
                all_iocs.extend(result.iocs)
                collection_results.append(result.dict())
                log.info(f"{result.source}: {result.total_collected} IOCs")
        
        # Save collection results
        self._save_collection_results(collection_results)
        
        log.info(f"Total collected: {len(all_iocs)} IOCs")
        return all_iocs
    
    def _enrichment_priority(self, ioc: IOC) -> tuple:
        """
        Calculate priority score for enrichment
        Priority: high confidence, trusted source, recent first_seen
        
        Args:
            ioc: IOC to calculate priority for
        
        Returns:
            Tuple (confidence, source_weight, first_seen) for sorting
        """
        # Source weight - more trusted sources have higher weight
        source_weight = {
            "malwarebazaar": 3,
            "alienvault_otx": 2,
            "urlhaus": 2,
            "abuseipdb": 1
        }
        
        weight = source_weight.get(ioc.source.lower(), 0)
        confidence = ioc.confidence or 0.0
        first_seen = ioc.first_seen or datetime.min
        
        return (confidence, weight, first_seen)
    
    async def process(self, iocs: List[IOC], filter_existing: bool = True) -> List[IOC]:
        """
        Process IOCs: normalize, validate, deduplicate, filter, enrich, label
        
        Args:
            iocs: List of IOCs to process
            filter_existing: If True, filter out IOCs already in database
        
        Returns:
            List of processed IOCs
        """
        start_time = datetime.now()
        log = get_logger(component="engine", stage="process")
        log.info(f"Starting processing {len(iocs)} IOCs")
        
        # 0. Filter existing IOCs from database (if database available)
        if filter_existing and self.postgres_storage:
            iocs = self.postgres_storage.filter_existing_iocs(iocs)
            log.info(f"After filtering existing IOCs: {len(iocs)} IOCs")
        
        # 1. Normalize
        log_normalize = get_logger(component="engine", stage=PipelineStage.NORMALIZE)
        iocs = self.normalizer.normalize_batch(iocs)
        log_normalize.info(f"After normalize: {len(iocs)} IOCs")
        
        # 2. Validate
        log_validate = get_logger(component="engine", stage=PipelineStage.VALIDATE)
        iocs = self.validator.validate_batch(iocs)
        log_validate.info(f"After validate: {len(iocs)} IOCs")
        
        # 3. Deduplicate
        log_dedup = get_logger(component="engine", stage=PipelineStage.DEDUP)
        iocs = self.deduplicator.deduplicate(iocs)
        log_dedup.info(f"After deduplicate: {len(iocs)} IOCs")
        
        # 4. Whitelist filter
        log_whitelist = get_logger(component="engine", stage=PipelineStage.WHITELIST)
        iocs = self.whitelist_filter.filter(iocs)
        log_whitelist.info(f"After whitelist filter: {len(iocs)} IOCs")
        
        # 5. Enrichment (enrich data with AbuseIPDB and VirusTotal)
        # Sort by priority before enriching to prioritize dangerous IOCs
        if iocs:
            log_enrich = get_logger(component="engine", stage=PipelineStage.ENRICH)
            # Sort by priority: high confidence, trusted source, recent first_seen
            iocs.sort(key=self._enrichment_priority, reverse=True)
            log_enrich.debug(f"Sorted IOCs by priority (confidence, source weight, first_seen)")
            
            # Prioritize enriching hashes first (hashes need VirusTotal enrichment)
            hash_iocs = [ioc for ioc in iocs if ioc.type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]]
            non_hash_iocs = [ioc for ioc in iocs if ioc.type not in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]]
            
            # ✅ FIX: Reduce number of IOCs to enrich to make program run faster and avoid timeout
            # Enrich all hashes (no limit) + max 50 non-hash IOCs (reduced from 100 to 50)
            max_non_hash = min(50, len(non_hash_iocs))  # Reduced from 100 to 50 to run faster
            iocs_to_enrich = hash_iocs + non_hash_iocs[:max_non_hash]
            
            enriched_iocs = await self.enricher.enrich_batch(iocs_to_enrich, sequential=True)
            
            # Update list with enriched IOCs
            enriched_dict = {ioc.value: ioc for ioc in enriched_iocs}
            for i, ioc in enumerate(iocs):
                if ioc.value in enriched_dict:
                    iocs[i] = enriched_dict[ioc.value]
            
            log_enrich.info(f"Enriched {len(hash_iocs)} hash + {max_non_hash} non-hash IOCs (total {len(iocs_to_enrich)}/{len(iocs)} IOCs)")
        
        # 6. Labeling (after enrichment data is available)
        log_label = get_logger(component="engine", stage=PipelineStage.LABEL)
        iocs = self.labeler.label_batch(iocs)
        log_label.info(f"After labeling: {len(iocs)} IOCs")
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        log.info(f"Completed processing in {duration:.2f}s")
        
        return iocs
    
    async def export_to_misp(self, iocs: List[IOC]) -> int:
        """
        Export IOCs to MISP
        
        Args:
            iocs: List of IOCs
        
        Returns:
            Number of IOCs exported
        """
        log = get_logger(component="engine", stage=PipelineStage.STORAGE)
        if not self.misp_storage:
            log.warning("MISP not available. Skipping export.")
            return 0
        
        log.info(f"Starting export of {len(iocs)} IOCs to MISP")
        count = self.misp_storage.save_batch(iocs, create_event=True)
        log.info(f"Exported {count} IOCs to MISP")
        return count
    
    def save_to_database(self, iocs: List[IOC]) -> int:
        """
        Save IOCs to database
        
        Args:
            iocs: List of IOCs
        
        Returns:
            Number of IOCs saved
        """
        log = get_logger(component="engine", stage=PipelineStage.STORAGE)
        if not self.postgres_storage:
            log.warning("Database not available. Skipping storage.")
            return 0
        
        log.info(f"Starting save of {len(iocs)} IOCs to database")
        count = self.postgres_storage.save_batch(iocs)
        log.info(f"Saved {count} IOCs to database")
        return count
    
    def save_results(self, iocs: List[IOC], start_time: datetime, end_time: datetime):
        """
        Save collection results
        
        Args:
            iocs: List of IOCs
            start_time: Start time
            end_time: End time
        """
        timestamp = start_time.strftime("%Y%m%d_%H%M%S")
        
        # Lưu JSON
        results_file = COLLECTIONS_DIR / f"collection_{timestamp}.json"
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump({
                "start_time": start_time.isoformat(),
                "end_time": end_time.isoformat(),
                "duration_seconds": (end_time - start_time).total_seconds(),
                "total_iocs": len(iocs),
                "iocs": [ioc.to_dict() if hasattr(ioc, 'to_dict') else ioc.dict() for ioc in iocs]
            }, f, indent=2, default=str)
        
        self.log.info(f"Saved results to {results_file}")
    
    def _save_collection_results(self, results: List[Dict[str, Any]]):
        """Save collection results"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        results_file = RAW_DATA_DIR / f"collection_raw_{timestamp}.json"
        
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, default=str)
    
    async def run_once(self, state_manager=None):
        """
        Run one complete IOC collection and processing cycle
        
        Args:
            state_manager: StateManager to save last_collection_time (optional)
        
        Returns:
            int: Number of IOCs processed
        """
        start_time = datetime.now()
        
        self.log.info("=== STARTING IOC COLLECTION CYCLE ===")
        
        # Collect
        raw_iocs = await self.collect_all(state_manager=state_manager)
        if not raw_iocs:
            self.log.info("No new IOCs.")
            if state_manager:
                state_manager.update_collection(ioc_count=0)
            return 0
        
        # Process
        processed_iocs = await self.process(raw_iocs)
        if not processed_iocs:
            self.log.info("No valid IOCs after processing.")
            if state_manager:
                state_manager.update_collection(ioc_count=0)
            return 0
        
        # Save to DB first (history & global dedup)
        if self.postgres_storage:
            self.save_to_database(processed_iocs)
        
        # Export to MISP for SOC/IR
        if self.misp_storage:
            await self.export_to_misp(processed_iocs)
        
        # Save results
        end_time = datetime.now()
        self.save_results(processed_iocs, start_time, end_time)
        
        # Save last_collection_time
        if state_manager:
            state_manager.update_collection(ioc_count=len(processed_iocs))
            # Update per-source timestamps with actual IOC count from each source
            from collections import Counter
            source_counts = Counter(ioc.source for ioc in processed_iocs)
            for source, count in source_counts.items():
                state_manager.update_collection(ioc_count=count, source=source)
        
        self.log.info("=== CYCLE COMPLETED ===")
        return len(processed_iocs)
    
    async def run_forever(self, shutdown_event: Optional[asyncio.Event] = None):
        """
        Run engine as a daemon service - infinite loop with interval
        
        Args:
            shutdown_event: Event to signal shutdown (optional)
        
        Returns:
            None
        """
        self.log.info(
            f"Engine started – Cycle: {COLLECTION_INTERVAL_HOURS} hours"
        )
        
        while True:
            # Check shutdown signal
            if shutdown_event and shutdown_event.is_set():
                self.log.info("Received shutdown signal, stopping engine...")
                break
            
            try:
                await self.run_once()
            except Exception as e:
                self.log.exception(f"Critical error in Engine: {e}")
            
            # Check shutdown signal before sleep
            if shutdown_event and shutdown_event.is_set():
                self.log.info("Received shutdown signal, stopping engine...")
                break
            
            self.log.info(f"Sleeping {COLLECTION_INTERVAL_HOURS} hours...")
            
            # Sleep with ability to be interrupted by shutdown signal
            if shutdown_event:
                try:
                    # Sleep with small timeout to check shutdown signal frequently
                    sleep_interval = min(60, COLLECTION_INTERVAL_HOURS * 3600)  # Check every 60s
                    total_slept = 0
                    total_sleep = COLLECTION_INTERVAL_HOURS * 3600
                    
                    while total_slept < total_sleep:
                        if shutdown_event.is_set():
                            break
                        await asyncio.sleep(sleep_interval)
                        total_slept += sleep_interval
                except asyncio.CancelledError:
                    self.log.info("Sleep cancelled, stopping engine...")
                    break
            else:
                await asyncio.sleep(COLLECTION_INTERVAL_HOURS * 3600)
    
    async def shutdown(self):
        """
        Graceful shutdown - close all resources
        
        ✅ FIX: Use shutdown() method of BaseCollector
        
        Closes:
        - HTTP clients in collectors (via shutdown() method)
        - HTTP clients in enricher
        - Database connections
        - MISP connections
        """
        self.log.info("Starting graceful shutdown...")
        
        # 1. ✅ FIX: Close HTTP clients in collectors via shutdown() method
        for collector in self.collectors:
            if hasattr(collector, 'shutdown'):
                try:
                    await collector.shutdown()
                    self.log.debug(f"Closed HTTP client for collector {collector.name}")
                except Exception as e:
                    self.log.warning(f"Error closing HTTP client for collector {collector.name}: {e}")
            elif hasattr(collector, 'http_client') and collector.http_client:
                # Fallback for collectors without shutdown() method
                try:
                    await collector.http_client.close()
                    self.log.debug(f"Closed HTTP client for collector {collector.name} (fallback)")
                except Exception as e:
                    self.log.warning(f"Error closing HTTP client for collector {collector.name}: {e}")
        
        # 2. Close HTTP clients in enricher
        if hasattr(self.enricher, 'abuseipdb_client') and self.enricher.abuseipdb_client:
            try:
                await self.enricher.abuseipdb_client.close()
                self.log.debug("Closed AbuseIPDB HTTP client")
            except Exception as e:
                self.log.warning(f"Error closing AbuseIPDB HTTP client: {e}")
        
        if hasattr(self.enricher, 'virustotal_client') and self.enricher.virustotal_client:
            try:
                await self.enricher.virustotal_client.close()
                self.log.debug("Closed VirusTotal HTTP client")
            except Exception as e:
                self.log.warning(f"Error closing VirusTotal HTTP client: {e}")
        
        # 3. Close database connection
        if self._postgres_storage and self._postgres_storage is not False:
            try:
                if hasattr(self._postgres_storage, 'engine'):
                    self._postgres_storage.engine.dispose()
                    self.log.debug("Closed PostgreSQL connection pool")
            except Exception as e:
                self.log.warning(f"Error closing PostgreSQL connection: {e}")
        
        # 4. MISP doesn't need special connection closing (pymisp manages itself)
        # But can log if needed
        
        self.log.info("Graceful shutdown completed")

