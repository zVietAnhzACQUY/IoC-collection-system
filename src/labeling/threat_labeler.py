"""
Threat Labeler - Label threats for IOC
"""
from typing import List, Set, Dict, Any, Optional
from loguru import logger
import yaml
from pathlib import Path

from src.models.ioc import IOC, ThreatType
from src.utils.logger import get_logger, PipelineStage


class ThreatLabeler:
    """Labeler to label threat types for IOC"""
    
    @staticmethod
    def _get_threat_type_value(threat_type) -> str:
        """Get string value from ThreatType enum or string"""
        if isinstance(threat_type, ThreatType):
            return threat_type.value
        elif isinstance(threat_type, str):
            return threat_type
        else:
            return str(threat_type)
    
    def __init__(self, rules_file: str = "configs/labeling_rules.yaml"):
        """
        Initialize threat labeler
        
        Args:
            rules_file: Path to labeling rules file
        """
        self.rules_file = Path(rules_file)
        self.rules = self._load_rules()
        self.log = get_logger(component="threat_labeler", stage=PipelineStage.LABEL)
        
        # Priority order of threat types (smaller number = higher priority)
        # 
        # ⚠️ ASSUMPTION: This priority is based on the principle "more specific = higher priority"
        # - BRUTE_FORCE (1): Very specific, clear behavior
        # - EXPLOIT (2): Specific, related to vulnerability
        # - PHISHING (3): Specific, clear target
        # - C2 (4): Command & Control - some SOCs may place higher than MALWARE
        # - SPAM (5): Less severe than malware
        # - MALWARE (6): General, may include many types
        # - SCANNING (7): Least severe among identifiable types
        # - UNKNOWN (99): Cannot be determined
        #
        # 💡 NOTE: This priority may not be suitable for every SOC:
        #   - Some SOCs place C2 > MALWARE (because C2 is usually more dangerous)
        #   - Some SOCs place EXPLOIT > BRUTE_FORCE (because exploit may be more critical)
        #
        # 🔧 CAN IMPROVE: Load priority from YAML config for easier customization
        priority_from_config = self.rules.get("threat_type_priority", {})
        if priority_from_config:
            # Load from config if available
            self.threat_type_priority = {}
            for threat_str, priority in priority_from_config.items():
                try:
                    threat_type = ThreatType[threat_str.upper()]
                    self.threat_type_priority[threat_type] = priority
                except (KeyError, AttributeError):
                    logger.warning(f"Unknown threat type in priority config: {threat_str}")
            # Ensure UNKNOWN always has highest priority (99)
            self.threat_type_priority[ThreatType.UNKNOWN] = 99
        else:
            # Default priority (hard-coded)
            self.threat_type_priority = {
                ThreatType.BRUTE_FORCE: 1,
                ThreatType.EXPLOIT: 2,
                ThreatType.PHISHING: 3,
                ThreatType.C2: 4,
                ThreatType.SPAM: 5,
                ThreatType.MALWARE: 6,
                ThreatType.SCANNING: 7,
                ThreatType.UNKNOWN: 99,
            }
    
    def _load_rules(self) -> dict:
        """Load labeling rules from file"""
        if not self.rules_file.exists():
            logger.warning(f"Labeling rules file does not exist: {self.rules_file}")
            return {}
        
        try:
            with open(self.rules_file, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            logger.error(f"Error loading labeling rules: {e}")
            return {}
    
    def label(self, ioc: IOC) -> IOC:
        """
        Label threat type for IOC
        Priority order: Enrichment → Tags → Source → Description
        
        ⚠️ NOTE: Labeler has the right to override threat_type from collector
        because enrichment data is stronger and more accurate than original source.
        
        ✅ NEW: Save all potential labels to threat_labels to track multiple signals
        
        Args:
            ioc: IOC to be labeled
        
        Returns:
            Labeled IOC (with threat_type and threat_labels)
        """
        original_threat_type = ioc.threat_type
        all_potential_labels: Set[ThreatType] = set()  # Accumulate all potential labels
        reasoning = []  # Track decision reasoning
        
        # 1. Highest priority: Label based on enrichment data (VT/AbuseIPDB)
        # _label_by_enrichment has accumulated multiple labels, get the whole set
        enrichment_labels = self._get_all_enrichment_labels(ioc, reasoning)
        all_potential_labels.update(enrichment_labels)
        threat_type = self._label_by_enrichment(ioc, reasoning)
        
        # 2. Fallback: Label based on tags (human-curated, higher priority than source)
        if threat_type == ThreatType.UNKNOWN:
            tag_threat_type = self._label_by_tags(ioc, reasoning)
            if tag_threat_type != ThreatType.UNKNOWN:
                all_potential_labels.add(tag_threat_type)
                threat_type = tag_threat_type
        
        # 3. Fallback: Label based on source (heuristic from collector)
        if threat_type == ThreatType.UNKNOWN:
            source_threat_type = self._label_by_source(ioc, reasoning)
            if source_threat_type != ThreatType.UNKNOWN:
                all_potential_labels.add(source_threat_type)
                threat_type = source_threat_type
        
        # 4. Final fallback: Label based on description
        if threat_type == ThreatType.UNKNOWN:
            desc_threat_type = self._label_by_description(ioc, reasoning)
            if desc_threat_type != ThreatType.UNKNOWN:
                all_potential_labels.add(desc_threat_type)
                threat_type = desc_threat_type
        
        # Add original_threat_type to all_potential_labels if exists
        if original_threat_type != ThreatType.UNKNOWN:
            all_potential_labels.add(original_threat_type)
        
        # ✅ FIX: Add final threat_type to all_potential_labels (ensure primary threat_type is always in threat_labels)
        if threat_type != ThreatType.UNKNOWN:
            all_potential_labels.add(threat_type)
        
        # Remove UNKNOWN from all_potential_labels
        all_potential_labels.discard(ThreatType.UNKNOWN)
        
        # Only override if new label is stronger than old label
        if original_threat_type != ThreatType.UNKNOWN:
            original_priority = self.threat_type_priority.get(original_threat_type, 99)
            new_priority = self.threat_type_priority.get(threat_type, 99)
            
            if new_priority < original_priority:
                # New label is stronger → override
                ioc.threat_type = threat_type
                reasoning.append(f"Override {self._get_threat_type_value(original_threat_type)} (priority={original_priority}) → {self._get_threat_type_value(threat_type)} (priority={new_priority})")
            else:
                # Keep old label
                ioc.threat_type = original_threat_type
                reasoning.append(f"Keep {self._get_threat_type_value(original_threat_type)} (priority={original_priority}) because new label {self._get_threat_type_value(threat_type)} (priority={new_priority}) is not stronger")
        else:
            # No old label → assign new label
            ioc.threat_type = threat_type
        
        # ✅ FIX: Save all potential labels (multiple signals)
        # Ensure final threat_type is always in threat_labels
        if ioc.threat_type != ThreatType.UNKNOWN:
            all_potential_labels.add(ioc.threat_type)
        
        # Remove UNKNOWN again (after adding final threat_type)
        all_potential_labels.discard(ThreatType.UNKNOWN)
        
        # Set threat_labels - ensure not empty if threat_type exists
        ioc.threat_labels = list(all_potential_labels) if all_potential_labels else []
        
        # ✅ FIX: If threat_labels is empty but threat_type exists, add threat_type
        if not ioc.threat_labels and ioc.threat_type != ThreatType.UNKNOWN:
            ioc.threat_labels = [ioc.threat_type]
        
        # Log final decision with reasoning
        reason_str = " | ".join(reasoning) if reasoning else "No data to label"
        labels_str = ", ".join([self._get_threat_type_value(t) for t in ioc.threat_labels]) if ioc.threat_labels else "none"
        self.log.debug(
            f"IOC {ioc.value}: {self._get_threat_type_value(original_threat_type)} → {self._get_threat_type_value(ioc.threat_type)} "
            f"(all_labels: [{labels_str}]) | Reason: {reason_str}"
        )
        
        return ioc
    
    def label_batch(self, iocs: List[IOC]) -> List[IOC]:
        """
        Label a batch of IOCs
        
        Args:
            iocs: List of IOCs
        
        Returns:
            List of labeled IOCs
        """
        return [self.label(ioc) for ioc in iocs]
    
    def _label_by_source(self, ioc: IOC, reasoning: List[str]) -> ThreatType:
        """
        Label based on collection source (read from config)
        
        Args:
            ioc: IOC to be labeled
            reasoning: List to track decision reasoning
        
        Returns:
            ThreatType from source mapping or UNKNOWN
        """
        source_defaults = self.rules.get("source_defaults", {})
        source_lower = ioc.source.lower()
        
        # Find mapping from config (case-insensitive)
        for source_key, threat_str in source_defaults.items():
            if source_key.lower() == source_lower:
                try:
                    threat_type = ThreatType[threat_str.upper()]
                    reasoning.append(f"Source '{ioc.source}' → {threat_type.value}")
                    return threat_type
                except (KeyError, AttributeError):
                    logger.warning(f"Unknown threat type in config: {threat_str}")
                    # ❌ BUG FIX: return here will stop the for loop, but it's correct to return
                    # However, if there are multiple sources in config, only check first matching source
                    # → Logic is correct, but can optimize: break and return after for loop
                    return ThreatType.UNKNOWN
        
        # ✅ FIX: return outside for loop to check all sources
        return ThreatType.UNKNOWN
    
    def _label_by_tags(self, ioc: IOC, reasoning: List[str]) -> ThreatType:
        """
        Label based on tags (read from config) - human-curated, high priority
        
        ✅ FIX: Iterate by priority order instead of hard-coding
        """
        tag_keywords = self.rules.get("tag_keywords", {})
        tags_lower = [tag.lower() for tag in ioc.tags]
        
        if not tags_lower:
            return ThreatType.UNKNOWN
        
        # ✅ FIX: Iterate by priority order (instead of hard-coding)
        # Sort threat types by priority (from high to low)
        threat_types_by_priority = sorted(
            self.threat_type_priority.items(),
            key=lambda x: x[1]  # Sort by priority value
        )
        
        # Check in priority order (from high to low)
        for threat_type, priority in threat_types_by_priority:
            # Skip UNKNOWN
            if threat_type == ThreatType.UNKNOWN:
                continue
            
            # Get threat_key from enum value
            threat_key = threat_type.value.lower()
            
            if threat_key in tag_keywords:
                keywords = tag_keywords[threat_key]
                # Check: keyword exists in any tag
                for keyword in keywords:
                    keyword_lower = keyword.lower()
                    for tag in tags_lower:
                        if keyword_lower in tag:
                            reasoning.append(f"Tag '{tag}' contains keyword '{keyword}' → {self._get_threat_type_value(threat_type)} (priority={priority})")
                            return threat_type
        
        return ThreatType.UNKNOWN
    
    def _label_by_description(self, ioc: IOC, reasoning: List[str]) -> ThreatType:
        """
        Label based on description (read from config)
        
        ✅ FIX: Iterate by priority order instead of hard-coding
        """
        if not ioc.description:
            return ThreatType.UNKNOWN
        
        desc_keywords = self.rules.get("description_keywords", {})
        desc_lower = ioc.description.lower()
        
        # ✅ FIX: Iterate by priority order (instead of hard-coding)
        # Sort threat types by priority (from high to low)
        threat_types_by_priority = sorted(
            self.threat_type_priority.items(),
            key=lambda x: x[1]  # Sort by priority value
        )
        
        # Check in priority order (from high to low)
        for threat_type, priority in threat_types_by_priority:
            # Skip UNKNOWN
            if threat_type == ThreatType.UNKNOWN:
                continue
            
            # Get threat_key from enum value
            threat_key = threat_type.value.lower()
            
            if threat_key in desc_keywords:
                keywords = desc_keywords[threat_key]
                for keyword in keywords:
                    if keyword.lower() in desc_lower:
                        reasoning.append(f"Description contains keyword '{keyword}' → {self._get_threat_type_value(threat_type)} (priority={priority})")
                        return threat_type
        
        return ThreatType.UNKNOWN
    
    def _label_by_enrichment(self, ioc: IOC, reasoning: List[str]) -> ThreatType:
        """
        Label based on enrichment data (VT/AbuseIPDB)
        Accumulate potential labels from both sources, then select label with highest priority
        
        Args:
            ioc: IOC to be labeled
            reasoning: List to track decision reasoning
        
        Returns:
            Selected ThreatType (highest priority among potential labels)
        """
        potential_labels: Set[ThreatType] = set()
        thresholds = self.rules.get("thresholds", {})
        vt_malicious_threshold = thresholds.get("vt_malicious_count", 10)
        abuse_high_threshold = thresholds.get("abuse_confidence_high", 80)
        abuse_medium_threshold = thresholds.get("abuse_confidence_medium", 25)
        
        # 1. Check VirusTotal
        vt_data = ioc.enrichment_data.get("virustotal", {})
        if vt_data:
            stats = vt_data.get("last_analysis_stats", {})
            malicious_count = stats.get("malicious", 0)
            
            # Malware detection: many engines detected
            if malicious_count >= vt_malicious_threshold:
                potential_labels.add(ThreatType.MALWARE)
                reasoning.append(f"VT: {malicious_count} engines detect malware (threshold={vt_malicious_threshold})")
            
            # Phishing detection via tags
            vt_tags_raw = vt_data.get("tags", [])
            vt_tags = [str(t).lower() for t in vt_tags_raw]
            vt_tag_mappings = self.rules.get("virustotal_tags", {})
            
            for threat_key, tag_list in vt_tag_mappings.items():
                # Fix: Check if keyword exists in any VT tag (not the other way around)
                for keyword in tag_list:
                    keyword_lower = keyword.lower()
                    for vt_tag in vt_tags:
                        if keyword_lower in vt_tag:
                            try:
                                threat_type = ThreatType[threat_key.upper()]
                                potential_labels.add(threat_type)
                                reasoning.append(f"VT tag '{vt_tag}' contains keyword '{keyword}' → {self._get_threat_type_value(threat_type)}")
                                break
                            except (KeyError, AttributeError):
                                logger.warning(f"Unknown threat type from VT tags: {threat_key}")
        
        # 2. Check AbuseIPDB
        abuse_data = ioc.enrichment_data.get("abuseipdb", {})
        source_metadata = ioc.source_metadata or {}
        
        # ✅ FIX: Check categories from both enrichment_data and source_metadata
        all_cats = []
        
        # Get categories from enrichment_data (if reports exist)
        if abuse_data:
            reports = abuse_data.get("reports", [])
            all_cats.extend([c for r in reports for c in r.get("categories", [])])
        
        # Get categories from source_metadata (if categoryIds exist)
        if source_metadata.get("categoryIds"):
            all_cats.extend(source_metadata.get("categoryIds", []))
        
        if abuse_data or source_metadata.get("categoryIds"):
            # Don't label if IP is whitelisted
            is_whitelisted = abuse_data.get("isWhitelisted", False) or source_metadata.get("isWhitelisted", False)
            if is_whitelisted:
                reasoning.append("AbuseIPDB: IP is whitelisted, skipping")
            else:
                # Map categories from config
                category_mappings = self.rules.get("abuseipdb_categories", {})
                has_category_match = False
                for cat_id in all_cats:
                    cat_str = str(cat_id)
                    if cat_str in category_mappings:
                        has_category_match = True
                        threat_str = category_mappings[cat_str]
                        try:
                            threat_type = ThreatType[threat_str.upper()]
                            potential_labels.add(threat_type)
                            reasoning.append(f"AbuseIPDB category {cat_id} → {threat_type.value}")
                        except (KeyError, AttributeError):
                            logger.warning(f"Unknown threat type from AbuseIPDB category {cat_id}: {threat_str}")
                
                # Fallback: Check by score if no category mapping matches
                if not has_category_match:
                    # ✅ FIX: Check both abuseConfidencePercentage (from enrichment) and abuseConfidenceScore (from source_metadata)
                    score = abuse_data.get("abuseConfidencePercentage") or abuse_data.get("abuseConfidenceScore", 0)
                    # If not in enrichment_data, check source_metadata
                    if score == 0:
                        score = source_metadata.get("abuseConfidenceScore", 0)
                    
                    if score >= abuse_high_threshold:
                        potential_labels.add(ThreatType.MALWARE)
                        reasoning.append(f"AbuseIPDB score {score}% >= {abuse_high_threshold}% → MALWARE")
                    elif score >= abuse_medium_threshold:
                        potential_labels.add(ThreatType.SCANNING)
                        reasoning.append(f"AbuseIPDB score {score}% >= {abuse_medium_threshold}% → SCANNING")
        
        # 3. Select label with highest priority (smallest priority number)
        if not potential_labels:
            return ThreatType.UNKNOWN
        
        # Remove UNKNOWN if other labels exist
        potential_labels.discard(ThreatType.UNKNOWN)
        
        if not potential_labels:
            return ThreatType.UNKNOWN
        
        # Select label with smallest priority (highest priority)
        best_label = min(potential_labels, key=lambda t: self.threat_type_priority.get(t, 99))
        reasoning.append(f"Select {self._get_threat_type_value(best_label)} (priority={self.threat_type_priority.get(best_label, 99)}) from {len(potential_labels)} potential labels")
        return best_label
    
    def _get_all_enrichment_labels(self, ioc: IOC, reasoning: List[str]) -> Set[ThreatType]:
        """
        Get all potential labels from enrichment data (not just the best label)
        
        ✅ NEW: Support multiple threat labels - save all signals
        
        Args:
            ioc: IOC to be labeled
            reasoning: List to track decision reasoning
        
        Returns:
            Set of potential ThreatTypes from enrichment data
        """
        potential_labels: Set[ThreatType] = set()
        thresholds = self.rules.get("thresholds", {})
        vt_malicious_threshold = thresholds.get("vt_malicious_count", 10)
        abuse_high_threshold = thresholds.get("abuse_confidence_high", 80)
        abuse_medium_threshold = thresholds.get("abuse_confidence_medium", 25)
        
        # 1. Check VirusTotal
        vt_data = ioc.enrichment_data.get("virustotal", {})
        if vt_data:
            stats = vt_data.get("last_analysis_stats", {})
            malicious_count = stats.get("malicious", 0)
            
            # Malware detection: many engines detected
            if malicious_count >= vt_malicious_threshold:
                potential_labels.add(ThreatType.MALWARE)
            
            # Phishing detection via tags
            vt_tags_raw = vt_data.get("tags", [])
            vt_tags = [str(t).lower() for t in vt_tags_raw]
            vt_tag_mappings = self.rules.get("virustotal_tags", {})
            
            for threat_key, tag_list in vt_tag_mappings.items():
                for keyword in tag_list:
                    keyword_lower = keyword.lower()
                    for vt_tag in vt_tags:
                        if keyword_lower in vt_tag:
                            try:
                                threat_type = ThreatType[threat_key.upper()]
                                potential_labels.add(threat_type)
                                break
                            except (KeyError, AttributeError):
                                pass
        
        # 2. Check AbuseIPDB
        abuse_data = ioc.enrichment_data.get("abuseipdb", {})
        if abuse_data:
            if not abuse_data.get("isWhitelisted", False):
                # Classify by Category ID
                reports = abuse_data.get("reports", [])
                all_cats = [c for r in reports for c in r.get("categories", [])]
                
                category_mappings = self.rules.get("abuseipdb_categories", {})
                for cat_id in all_cats:
                    cat_str = str(cat_id)
                    if cat_str in category_mappings:
                        threat_str = category_mappings[cat_str]
                        try:
                            threat_type = ThreatType[threat_str.upper()]
                            potential_labels.add(threat_type)
                        except (KeyError, AttributeError):
                            pass
                
                # Fallback: Check by score
                score = abuse_data.get("abuseConfidencePercentage") or abuse_data.get("abuseConfidenceScore", 0)
                if score == 0:
                    source_metadata = ioc.source_metadata or {}
                    score = source_metadata.get("abuseConfidenceScore", 0)
                
                if score >= abuse_high_threshold:
                    potential_labels.add(ThreatType.MALWARE)
                elif score >= abuse_medium_threshold:
                    potential_labels.add(ThreatType.SCANNING)
        
        return potential_labels

