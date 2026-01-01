"""
MISP Integration - Integration with MISP (Malware Information Sharing Platform)
"""
from typing import List, Optional, Tuple
from pathlib import Path
from loguru import logger
from pymisp import ExpandedPyMISP, MISPEvent, MISPAttribute, MISPTag
import urllib3
import warnings
import yaml

from src.models.ioc import IOC, IOCType, ThreatType
from src.utils.logger import get_logger, PipelineStage
from configs.settings import MISP_URL, MISP_API_KEY


class MISPStorage:
    """MISP storage handler"""
    
    def __init__(self, url: Optional[str] = None, api_key: Optional[str] = None):
        """
        Initialize MISP connection
        
        Args:
            url: MISP URL
            api_key: MISP API key
        """
        self.url = url or MISP_URL
        self.api_key = api_key or MISP_API_KEY
        self.misp = None
        
        # ✅ FIX: Load malware families từ config thay vì hard-code
        self.malware_families = self._load_malware_families()
        
        if self.url and self.api_key:
            try:
                # Disable InsecureRequestWarning when connecting to localhost ssl=False
                warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                self.misp = ExpandedPyMISP(self.url, self.api_key, ssl=False)
                logger.info("MISP connection successful")
            except Exception as e:
                logger.error(f"Error connecting to MISP: {e}")
        else:
            logger.warning("MISP URL or API key not available. Skipping MISP integration.")
    
    def save_ioc(self, ioc: IOC, event_id: Optional[int] = None) -> Tuple[bool, Optional[int]]:
        """
        Save an IOC to MISP
        
        Args:
            ioc: IOC to save
            event_id: Event ID (if None, create new event)
        
        Returns:
            Tuple (success: bool, event_id: Optional[int])
        """
        if not self.misp:
            return False, None
        
        try:
            # Map IOC type to MISP attribute type
            misp_type = self._map_ioc_type_to_misp(ioc.type)
            if not misp_type:
                logger.warning(f"Cannot map IOC type {ioc.type} to MISP attribute type for IOC {ioc.value} (source: {ioc.source})")
                return False, event_id
            
            logger.debug(f"Adding IOC {ioc.value} (type: {ioc.type} -> MISP: {misp_type}) to event {event_id or 'NEW'}")
            
            # Create or get event
            event_created_in_this_method = False
            if not event_id:
                event = MISPEvent()
                event.info = f"IoC Collection: {ioc.source}"
                event.distribution = 0  # Your organization only
                event.threat_level_id = self._map_threat_level(ioc.threat_type)
                result = self.misp.add_event(event)
                
                # add_event can return dict or MISPEvent object
                if isinstance(result, dict):
                    event_data = result.get('Event', {})
                    # Ensure event_data is dict
                    if not isinstance(event_data, dict):
                        event_data = {}
                    event_id = event_data.get('id')
                    event_uuid = event_data.get('uuid')
                else:
                    # If it's an object
                    event_id = result.id if hasattr(result, 'id') else None
                    event_uuid = result.uuid if hasattr(result, 'uuid') else None
                
                if event_id:
                    logger.info(f"Created MISP event {event_id} for source: {ioc.source}")
                else:
                    logger.error(f"Cannot create event for source: {ioc.source}")
                    return False, None
                
                # Add tags to event (high level - management and classification)
                # Event does NOT have threat-type tag - only source, tlp, status, collection
                event_tags = self._build_event_tags(ioc.source)
                for tag_name in event_tags:
                    try:
                        # Use UUID to tag event
                        self.misp.tag(event_uuid, tag_name)
                    except Exception as e:
                        # If tagging by UUID fails, try by ID
                        try:
                            self.misp.tag(event_id, tag_name)
                        except Exception as e2:
                            logger.debug(f"Cannot add tag {tag_name} to event: {e2}")
            
            # Create attribute
            attribute = MISPAttribute()
            attribute.type = misp_type
            attribute.value = ioc.value
            
            # Add category for attribute
            category = self._map_ioc_to_category(ioc.type, ioc.source, ioc)
            if category:
                attribute.category = category
            
            # Improve comment with more detailed information
            comment = self._build_attribute_comment(ioc)
            attribute.comment = comment
            
            # Set to_ids: True if high confidence and not UNKNOWN/SCANNING
            attribute.to_ids = self._should_set_to_ids(ioc)
            
            # ✅ FIX: Cache tags to avoid calling _build_attribute_tags multiple times
            if not hasattr(ioc, '_misp_tags') or ioc._misp_tags is None:
                ioc._misp_tags = self._build_attribute_tags(ioc)
            tag_names = ioc._misp_tags
            # Attach tag directly to attribute to avoid dependency on add_attribute_tag step
            if tag_names:
                for tag_name in tag_names:
                    try:
                        attribute.add_tag(tag_name.strip())
                    except Exception as e:
                        logger.debug(f"Cannot add_tag {tag_name} to attribute before create: {e}")
            
            # Add attribute to event first
            try:
                result = self.misp.add_attribute(event_id, attribute)
                if result is None:
                    logger.warning(f"Cannot add attribute for IOC {ioc.value} (type: {misp_type}, source: {ioc.source}) to event {event_id} - add_attribute returned None")
                    return False, event_id
            except Exception as e:
                logger.error(f"Error calling add_attribute for IOC {ioc.value} (type: {misp_type}, source: {ioc.source}) to event {event_id}: {e}", exc_info=True)
                return False, event_id
            
            # Get attribute ID/UUID from result
            attribute_id = None
            attribute_uuid = None
            if isinstance(result, dict):
                attribute_id = result.get('id')
                attribute_uuid = result.get('uuid')
            elif hasattr(result, 'id'):
                attribute_id = result.id
                attribute_uuid = getattr(result, 'uuid', None)
            
            if not attribute_id and not attribute_uuid:
                logger.warning(f"Cannot get attribute ID/UUID for IOC {ioc.value}")
                # Still return success because attribute was added, just couldn't add tags
                return True, event_id
            
            # ✅ FIX: Attach malware-family galaxy nếu có (sử dụng galaxies thay vì tags)
            identifier = attribute_uuid or attribute_id
            malware_family = self._extract_malware_family(ioc)
            if malware_family:
                self._attach_malware_family_galaxy(identifier, ioc)
            
            # Add tags to attribute after it has been created
            tags_added = 0
            tags_failed = 0
            
            for tag_name in tag_names:
                if not tag_name or not isinstance(tag_name, str):
                    logger.warning(f"Invalid tag name for IOC {ioc.value}: {tag_name}")
                    continue
                    
                try:
                    # Use add_attribute_tag to add tag after attribute has been created
                    self.misp.add_attribute_tag(identifier, tag_name.strip())
                    tags_added += 1
                except Exception as e:
                    tags_failed += 1
                    logger.warning(f"Cannot add tag '{tag_name}' to attribute for IOC {ioc.value}: {e}")
            
            if tags_added > 0:
                logger.debug(f"Added {tags_added} tags for IOC {ioc.value} (source: {ioc.source})")
            if tags_failed > 0:
                logger.warning(f"Cannot add {tags_failed}/{len(tag_names)} tags for IOC {ioc.value} (source: {ioc.source})")
            
            logger.debug(f"Saved IOC {ioc.value} to MISP event {event_id} with {tags_added} tags")
            return True, event_id
        except Exception as e:
            logger.error(f"Error saving IOC {ioc.value} to MISP: {e}", exc_info=True)
            return False, event_id
    
    def save_batch(self, iocs: List[IOC], create_event: bool = True) -> int:
        """
        Save multiple IOCs to MISP (batch mode - optimize API calls)
        Group IOCs by source and create 1 event per source
        
        Args:
            iocs: List of IOCs
            create_event: Create new event for each source
        
        Returns:
            Number of IOCs saved successfully
        """
        if not self.misp or not iocs:
            return 0
        
        # Group IOCs by source
        from collections import defaultdict
        iocs_by_source = defaultdict(list)
        for ioc in iocs:
            iocs_by_source[ioc.source].append(ioc)
        
        total_saved = 0
        
        # Process each source with batch update
        for source, source_iocs in iocs_by_source.items():
            logger.info(f"Processing {len(source_iocs)} IOCs from source: {source} (batch mode)")
            
            if create_event:
                # Create new event with batch attributes
                saved_count = self._save_iocs_to_new_event(source, source_iocs)
            else:
                # Find existing event or create new, then batch add attributes
                event_id = self._find_existing_event(source)
                if event_id:
                    saved_count = self._save_iocs_to_existing_event(event_id, source, source_iocs)
                else:
                    # No existing event found, create new
                    saved_count = self._save_iocs_to_new_event(source, source_iocs)
            
            logger.info(f"Source {source}: {saved_count}/{len(source_iocs)} IOCs successful")
            total_saved += saved_count
        
        logger.info(f"Total saved {total_saved}/{len(iocs)} IOCs to MISP (batch mode)")
        return total_saved
    
    def _save_iocs_to_new_event(self, source: str, iocs: List[IOC]) -> int:
        """
        Create new event and batch add all attributes at once
        
        Args:
            source: Source name
            iocs: List of IOCs to save
        
        Returns:
            Number of IOCs saved successfully
        """
        if not iocs:
            return 0
        
        try:
            # Build attributes list first
            attributes_data = []
            ioc_tag_mappings = []  # Save mapping between IOC and its tags
            
            for ioc in iocs:
                misp_type = self._map_ioc_type_to_misp(ioc.type)
                if not misp_type:
                    logger.debug(f"Cannot map IOC type {ioc.type} for IOC {ioc.value}, skipping")
                    continue
                
                # ✅ FIX: Cache tags to avoid calling _build_attribute_tags multiple times
                if not hasattr(ioc, '_misp_tags') or ioc._misp_tags is None:
                    ioc._misp_tags = self._build_attribute_tags(ioc)
                tags = ioc._misp_tags
                
                # Build attribute data
                attr_data = {
                    'type': misp_type,
                    'value': ioc.value,
                }
                if tags:
                    attr_data['Tag'] = [{'name': t.strip()} for t in tags if t]
                
                # Add category
                category = self._map_ioc_to_category(ioc.type, source, ioc)
                if category:
                    attr_data['category'] = category
                
                # Add comment
                comment = self._build_attribute_comment(ioc)
                if comment:
                    attr_data['comment'] = comment
                
                # Set to_ids: True if high confidence and not UNKNOWN/SCANNING
                # to_ids = True → attribute will be exported for SOC/SIEM
                attr_data['to_ids'] = self._should_set_to_ids(ioc)
                
                attributes_data.append(attr_data)
                
                # Save tags to add later (in case Tag doesn't apply when creating)
                # ✅ FIX: Use cached tags
                ioc_tag_mappings.append({
                    'value': ioc.value,
                    'tags': tags  # Already cached above
                })
            
            if not attributes_data:
                logger.warning(f"No valid IOCs to save for source {source}")
                return 0
            
            # Create event with attributes
            event = MISPEvent()
            event.info = f"IoC Collection: {source}"
            event.distribution = 0  # Your organization only
            
            # Threat level: Set default to Medium (2) instead of based on first IOC
            # Because event doesn't represent threat, just "set of IOCs collected from source"
            # Specific threat level will be determined at attribute level
            event.threat_level_id = 2  # Medium (1=High, 2=Medium, 3=Low, 4=Undefined)
            
            # Create event first (without attributes)
            result = self.misp.add_event(event)
            
            # Get event ID/UUID
            if isinstance(result, dict):
                event_data = result.get('Event', {})
                # Ensure event_data is dict
                if not isinstance(event_data, dict):
                    event_data = {}
                event_id = event_data.get('id')
                event_uuid = event_data.get('uuid')
                created_attributes = event_data.get('Attribute', [])
            else:
                event_id = result.id if hasattr(result, 'id') else None
                event_uuid = result.uuid if hasattr(result, 'uuid') else None
                created_attributes = getattr(result, 'attributes', []) if hasattr(result, 'attributes') else []
            
            if not event_id:
                logger.error(f"Cannot create event for source: {source}")
                return 0
            
            logger.info(f"Created MISP event {event_id} (source: {source}), batch adding {len(attributes_data)} attributes")
            
            # Add tags for event (high level - management and classification)
            # Event does NOT have threat-type tag - only source, tlp, status, collection
            # Threat-type only exists at attribute level
            event_tags = self._build_event_tags(source)
            for tag_name in event_tags:
                try:
                    self.misp.tag(event_uuid or event_id, tag_name)
                except Exception as e:
                    logger.debug(f"Cannot add tag {tag_name} to event: {e}")
            
            # Batch add attributes to newly created event
            try:
                # Use add_attribute with list of attributes
                add_result = self.misp.add_attribute(event_id, attributes_data)
                
                # Process result from batch add
                if isinstance(add_result, dict):
                    created_attributes = add_result.get('Attribute', [])
                elif isinstance(add_result, list):
                    created_attributes = add_result
                elif add_result:
                    # Could be single attribute object
                    created_attributes = [add_result]
                else:
                    created_attributes = []
                
                # Add tags and galaxies for each attribute
                tags_added_count = 0
                galaxies_added_count = 0
                for i, created_attr in enumerate(created_attributes):
                    if i < len(ioc_tag_mappings) and i < len(iocs):
                        # Get identifier (UUID or ID)
                        if isinstance(created_attr, dict):
                            attr_identifier = created_attr.get('uuid') or created_attr.get('id')
                        else:
                            attr_identifier = getattr(created_attr, 'uuid', None) or getattr(created_attr, 'id', None)
                        
                        if attr_identifier:
                            # Add tags
                            for tag_name in ioc_tag_mappings[i]['tags']:
                                try:
                                    self.misp.add_attribute_tag(attr_identifier, tag_name.strip())
                                    tags_added_count += 1
                                except Exception as e:
                                    logger.debug(f"Cannot add tag {tag_name} for attribute {ioc_tag_mappings[i]['value']}: {e}")
                            
                            # Attach malware-family galaxy nếu có
                            ioc = iocs[i]
                            galaxy_attached = self._attach_malware_family_galaxy(attr_identifier, ioc)
                            if galaxy_attached:
                                galaxies_added_count += 1
                
                if tags_added_count > 0:
                    logger.debug(f"Added {tags_added_count} tags for {len(created_attributes)} attributes")
                if galaxies_added_count > 0:
                    logger.debug(f"Attached {galaxies_added_count} galaxy clusters for {len(created_attributes)} attributes")
                
                logger.info(f"Batch added {len(created_attributes)} attributes to event {event_id}")
                return len(created_attributes)
                
            except Exception as e:
                logger.warning(f"Batch add attributes failed, fallback to one by one: {e}")
                # Fallback: add one by one
                return self._save_iocs_fallback(source, iocs, event_id)
            
        except Exception as e:
            logger.error(f"Error batch saving IOCs for source {source}: {e}", exc_info=True)
            # Fallback: try saving one by one
            logger.info(f"Fallback: saving each IOC one by one for source {source}")
            return self._save_iocs_fallback(source, iocs, None)
    
    def _save_iocs_to_existing_event(self, event_id: int, source: str, iocs: List[IOC]) -> int:
        """
        Batch add attributes to existing event
        
        Args:
            event_id: Event ID
            source: Source name
            iocs: List of IOCs to save
        
        Returns:
            Number of IOCs saved successfully
        """
        if not iocs:
            return 0
        
        try:
            # Build attributes list
            attributes_data = []
            ioc_tag_mappings = []
            
            for ioc in iocs:
                misp_type = self._map_ioc_type_to_misp(ioc.type)
                if not misp_type:
                    continue
                
                # ✅ FIX: Cache tags để tránh gọi _build_attribute_tags nhiều lần
                if not hasattr(ioc, '_misp_tags') or ioc._misp_tags is None:
                    ioc._misp_tags = self._build_attribute_tags(ioc)
                tags = ioc._misp_tags
                
                attr_data = {
                    'type': misp_type,
                    'value': ioc.value,
                }
                if tags:
                    attr_data['Tag'] = [{'name': t.strip()} for t in tags if t]
                
                category = self._map_ioc_to_category(ioc.type, source, ioc)
                if category:
                    attr_data['category'] = category
                
                comment = self._build_attribute_comment(ioc)
                if comment:
                    attr_data['comment'] = comment
                
                # Set to_ids: True nếu confidence cao và không phải UNKNOWN/SCANNING
                attr_data['to_ids'] = self._should_set_to_ids(ioc)
                
                attributes_data.append(attr_data)
                ioc_tag_mappings.append({
                    'value': ioc.value,
                    'tags': self._build_attribute_tags(ioc)
                })
            
            if not attributes_data:
                return 0
            
            # Batch add attributes vào event
            # PyMISP có thể nhận list of attribute dicts hoặc MISPAttribute objects
            try:
                # Thử dùng add_attribute với list
                result = self.misp.add_attribute(event_id, attributes_data)
                
                # Xử lý kết quả
                if isinstance(result, dict):
                    created_attributes = result.get('Attribute', [])
                elif isinstance(result, list):
                    created_attributes = result
                else:
                    # Nếu không phải list/dict, có thể là single attribute hoặc error
                    created_attributes = [result] if result else []
                
                # Thêm tags và galaxy cho attributes
                tags_added_count = 0
                galaxies_added_count = 0
                for i, created_attr in enumerate(created_attributes):
                    if i < len(ioc_tag_mappings) and i < len(iocs):
                        # Lấy identifier (UUID hoặc ID)
                        if isinstance(created_attr, dict):
                            attr_identifier = created_attr.get('uuid') or created_attr.get('id')
                        else:
                            attr_identifier = getattr(created_attr, 'uuid', None) or getattr(created_attr, 'id', None)
                        
                        if attr_identifier:
                            # Thêm tags
                            for tag_name in ioc_tag_mappings[i]['tags']:
                                try:
                                    self.misp.add_attribute_tag(attr_identifier, tag_name.strip())
                                    tags_added_count += 1
                                except Exception as e:
                                    logger.debug(f"Cannot add tag {tag_name}: {e}")
                            
                            # ✅ FIX: Attach malware-family galaxy if available
                            ioc = iocs[i]
                            galaxy_attached = self._attach_malware_family_galaxy(attr_identifier, ioc)
                            if galaxy_attached:
                                galaxies_added_count += 1
                
                if galaxies_added_count > 0:
                    logger.debug(f"Attached {galaxies_added_count} galaxy clusters for {len(created_attributes)} attributes")
                
                logger.debug(f"Batch added {len(created_attributes)} attributes to event {event_id}")
                return len(created_attributes)
                
            except Exception as e:
                # If batch add fails, fallback to one by one
                logger.warning(f"Batch add attributes failed, fallback to one by one: {e}")
                return self._save_iocs_fallback(source, iocs, event_id)
                
        except Exception as e:
            logger.error(f"Error batch adding attributes to event {event_id}: {e}", exc_info=True)
            return self._save_iocs_fallback(source, iocs, event_id)
    
    def _save_iocs_fallback(self, source: str, iocs: List[IOC], event_id: Optional[int]) -> int:
        """
        Fallback method: save each IOC one by one (if batch mode fails)
        
        Args:
            source: Source name
            iocs: List of IOCs
            event_id: Event ID (if available)
        
        Returns:
            Number of IOCs saved successfully
        """
        saved_count = 0
        for ioc in iocs:
            success, returned_event_id = self.save_ioc(ioc, event_id)
            if success:
                saved_count += 1
                if event_id is None and returned_event_id:
                    event_id = returned_event_id
        return saved_count
    
    def _find_existing_event(self, source: str) -> Optional[int]:
        """
        Find existing event for source (on same day)
        
        ✅ FIX: Search by tag instead of info to avoid dependency on format
        
        Args:
            source: Source name
        
        Returns:
            Event ID if found, None if not
        """
        try:
            from datetime import datetime
            today = datetime.now().strftime("%Y-%m-%d")
            
            # ✅ FIX: Search by tag instead of info (more robust, doesn't depend on format)
            # Tag format: source:{source} (already added in _build_event_tags)
            source_tag = f"source:{source}"
            
            try:
                # Try search by tag first (most accurate)
                events = self.misp.search(
                    controller='events',
                    tags=[source_tag],
                    date=today,
                    limit=1
                )
            except Exception as tag_error:
                # Fallback: search by info if tag search fails
                logger.debug(f"Tag search failed, fallback to info search: {tag_error}")
            events = self.misp.search(
                controller='events',
                info=f"IoC Collection: {source}",
                date=today,
                limit=1
            )
            
            if events and len(events) > 0:
                first_event = events[0]
                # Handle both dict and object responses
                if isinstance(first_event, dict):
                    event = first_event.get('Event', {})
                    if isinstance(event, dict):
                        return event.get('id')
                    elif hasattr(event, 'id'):
                        return event.id
                elif hasattr(first_event, 'Event'):
                    event = first_event.Event
                    if isinstance(event, dict):
                        return event.get('id')
                    elif hasattr(event, 'id'):
                        return event.id
                elif hasattr(first_event, 'id'):
                    return first_event.id
            
            return None
        except Exception as e:
            logger.warning(f"Cannot find existing event for {source}: {e}")
            return None
    
    def _map_ioc_type_to_misp(self, ioc_type: IOCType) -> Optional[str]:
        """Map IOC type sang MISP attribute type"""
        mapping = {
            IOCType.IP: "ip-src",
            IOCType.DOMAIN: "domain",
            IOCType.URL: "url",
            IOCType.HASH_MD5: "md5",
            IOCType.HASH_SHA1: "sha1",
            IOCType.HASH_SHA256: "sha256",
            IOCType.EMAIL: "email-src"
        }
        return mapping.get(ioc_type)
    
    def _map_ioc_to_category(self, ioc_type: IOCType, source: str, ioc: IOC = None) -> str:
        """
        Map IOC type và source sang MISP category
        
        Args:
            ioc_type: Loại IOC
            source: Nguồn thu thập
            ioc: IOC object (để phân tích threat_type và description)
        
        Returns:
            MISP category string
        """
        # Hash từ malware sources -> Payload delivery
        if ioc_type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]:
            # Theo taxonomy chuẩn của MISP, không có category "Payload type".
            # Dùng "Payload delivery" cho mọi hash để tránh lỗi:
            # "Options depend on the selected category."
            return "Payload delivery"
        
        # Domain: phân biệt C2/infra vs payload delivery
        if ioc_type == IOCType.DOMAIN:
            if ioc:
                # Domain C2/infra: threat_type là C2 hoặc có từ khóa trong description
                if ioc.threat_type == ThreatType.C2:
                    return "Network activity"
                # Kiểm tra description/tags có chứa từ khóa C2/infra không
                desc_lower = (ioc.description or "").lower()
                tags_lower = " ".join([t.lower() for t in ioc.tags])
                combined_text = f"{desc_lower} {tags_lower}"
                c2_keywords = ["c2", "command-and-control", "c&c", "infra", "infrastructure", "apt"]
                if any(keyword in combined_text for keyword in c2_keywords):
                    return "Network activity"
                # Domain phục vụ payload (malware distribution, download)
                if ioc.threat_type == ThreatType.MALWARE:
                    payload_keywords = ["payload", "download", "malware", "drop"]
                    if any(keyword in combined_text for keyword in payload_keywords):
                        return "Payload delivery"
            # Mặc định cho domain: Network activity (thường là C2/infra)
            return "Network activity"
        
        # Network activity: IP, URL
        if ioc_type in [IOCType.IP, IOCType.URL]:
            return "Network activity"
        
        # Email
        if ioc_type == IOCType.EMAIL:
            return "Network activity"
        
        # Default
        return "Other"
    
    def _map_threat_level(self, threat_type: ThreatType) -> int:
        """Map threat type sang MISP threat level"""
        mapping = {
            ThreatType.MALWARE: 1,  # High
            ThreatType.PHISHING: 2,  # Medium
            ThreatType.C2: 1,  # High
            ThreatType.SPAM: 3,  # Low
            ThreatType.EXPLOIT: 1,  # High
            ThreatType.SCANNING: 2,  # Medium
            ThreatType.UNKNOWN: 4  # Undefined
        }
        return mapping.get(threat_type, 4)
    
    def _build_attribute_comment(self, ioc: IOC) -> str:
        """
        Build comment for attribute with detailed information
        
        Args:
            ioc: IOC object
        
        Returns:
            Comment string
        """
        comment_parts = []
        
        # Special description handling for OTX
        if ioc.source == "alienvault_otx":
            pulse_title = ioc.source_metadata.get("title", "")
            if pulse_title:
                # Determine domain type from threat_type and description
                desc_text = ""
                if ioc.type == IOCType.DOMAIN:
                    if ioc.threat_type == ThreatType.C2:
                        desc_text = "suspected C2 domain"
                    elif ioc.threat_type == ThreatType.MALWARE:
                        desc_text = "suspected malware infrastructure"
                    elif ioc.threat_type == ThreatType.PHISHING:
                        desc_text = "suspected phishing domain"
                    else:
                        desc_text = "threat infrastructure"
                
                if desc_text:
                    comment_parts.append(f"OTX Pulse: {pulse_title} – {desc_text}")
                else:
                    comment_parts.append(f"OTX Pulse: {pulse_title}")
            else:
                if ioc.description:
                    comment_parts.append(ioc.description)
        else:
            # For other sources, use original description
            if ioc.description:
                comment_parts.append(ioc.description)
        
        # Add confidence if available
        if ioc.confidence > 0:
            comment_parts.append(f"Confidence: {ioc.confidence*100:.1f}%")
        
        return " | ".join(comment_parts) if comment_parts else ""
    
    def _extract_threat_actor(self, ioc: IOC) -> Optional[str]:
        """
        Extract threat actor from IOC metadata
        
        ✅ FIX: Prioritize enrichment/structured tags first, heuristic last
        
        Priority order:
        1. Structured tags (threat-actor:, apt-)
        2. Enrichment data (VT, MISP galaxy)
        3. Source metadata (OTX pulse title) - heuristic
        
        Args:
            ioc: IOC object
        
        Returns:
            Threat actor name (normalized) or None
        """
        # 1. ✅ PRIORITY: Check structured tags first (most accurate)
        for tag in ioc.tags:
            if tag and isinstance(tag, str):
                tag_lower = tag.lower()
                # Find patterns like "apt-", "threat-actor:", "actor:", etc.
                if "threat-actor:" in tag_lower:
                    # Extract after "threat-actor:"
                    parts = tag_lower.split("threat-actor:", 1)
                    if len(parts) > 1:
                        actor = parts[1].strip().split()[0]  # Get first word
                        return actor.replace("_", "-").replace(" ", "-")
                elif "actor:" in tag_lower:
                    # Extract after "actor:"
                    parts = tag_lower.split("actor:", 1)
                    if len(parts) > 1:
                        actor = parts[1].strip().split()[0]
                        return actor.replace("_", "-").replace(" ", "-")
                elif tag_lower.startswith("apt-") or tag_lower.startswith("apt_"):
                    # Direct APT tag
                    actor = tag_lower.replace("_", "-").replace(" ", "-")
                    # Remove prefix "apt-" if present
                    if actor.startswith("apt-"):
                        return actor
                    return f"apt-{actor}"
        
        # 2. ✅ PRIORITY: Check enrichment data (VT may have threat actor info)
        if ioc.enrichment_data and "virustotal" in ioc.enrichment_data:
            vt_data = ioc.enrichment_data["virustotal"]
            if isinstance(vt_data, dict):
                # VT may have threat actor in tags or names
                vt_tags = vt_data.get("tags", [])
                for tag in vt_tags:
                    tag_str = str(tag).lower()
                    if "apt" in tag_str or "threat-actor" in tag_str:
                        # Normalize
                        normalized = tag_str.replace("_", "-").replace(" ", "-")
                        return normalized
        
        # 3. ✅ FALLBACK: Check source metadata (OTX pulse title) - heuristic
        if ioc.source == "alienvault_otx":
            pulse_title = ioc.source_metadata.get("title", "")
            if pulse_title:
                pulse_lower = pulse_title.lower()
                # Some common APT names (may be false positive)
                apt_patterns = [
                    "cloud atlas", "apt28", "apt29", "apt1", "apt10", "lazarus",
                    "fancy bear", "cozy bear", "sandworm", "equation group",
                    "turla", "duqu", "stuxnet", "flame", "havex", "darkhotel"
                ]
                for apt_name in apt_patterns:
                    if apt_name in pulse_lower:
                        # Normalize: "cloud atlas" -> "cloud-atlas"
                        return apt_name.replace(" ", "-")
                
                # Heuristic: Get from beginning of title (may be actor name)
                # ⚠️ WARNING: May be false positive with "APT campaign analysis"
                words = pulse_title.split()
                if len(words) >= 2:
                    # Get first 2 words
                    candidate = "-".join(words[:2]).lower()
                    # Remove words that are not names
                    exclude_words = ["campaign", "activity", "malware", "threat", "attack", "analysis", "report"]
                    candidate_words = [w for w in candidate.split("-") if w not in exclude_words]
                    if candidate_words and len(candidate_words) >= 2:
                        # Only return if at least 2 valid words (reduce false positive)
                        return "-".join(candidate_words[:2])
        
        return None
    
    def _get_confidence_tag(self, confidence: float) -> str:
        """
        Map confidence value sang confidence tag
        
        Args:
            confidence: Confidence value (0.0-1.0)
        
        Returns:
            Confidence tag string (confidence:low/medium/high)
        """
        if confidence < 0.3:
            return "confidence:low"
        elif confidence < 0.7:
            return "confidence:medium"
        else:
            return "confidence:high"
    
    def _get_tlp_tag(self, source: str, threat_type: ThreatType = None) -> str:
        """
        Determine TLP tag based on source (not threat_type)
        
        Args:
            source: Collection source
            threat_type: Threat type (no longer used, kept for backward compatibility)
        
        Returns:
            TLP tag (tlp:white/green/amber/red)
        """
        # Public sources -> TLP:WHITE
        public_sources = ["urlhaus", "malwarebazaar"]
        if source.lower() in public_sources:
            return "tlp:white"
        
        # Private sources -> TLP:GREEN (default)
        # Don't base on threat_type because event doesn't represent threat
        return "tlp:green"
    
    def _build_event_tags(self, source: str, threat_type: ThreatType = None, iocs: List[IOC] = None) -> List[str]:
        """
        Build list of tags for Event (high level - management and classification)
        
        Principle: Event does NOT represent threat → Event represents CONTEXT
        Threat-type only exists at ATTRIBUTE level, not EVENT level.
        
        Args:
            source: Collection source
            threat_type: Threat type (no longer used, kept for backward compatibility)
            iocs: List of IOCs (no longer used, kept for backward compatibility)
        
        Returns:
            List of tag names for Event (only includes: source, tlp, status, collection)
        """
        tag_names = []
        
        # 1. Source tag (required) - for search and filtering
        tag_names.append(f"source:{source}")
        
        # 2. TLP tag - access control (based on source, not threat_type)
        # Use default threat_type UNKNOWN to get safe TLP tag
        tlp_tag = self._get_tlp_tag(source, ThreatType.UNKNOWN)
        tag_names.append(tlp_tag)
        
        # 3. Status tag - mark status
        tag_names.append("status:ongoing")
        
        # 4. Collection tag - mark automated collection
        tag_names.append("collection:automated")
        
        # ❌ REMOVE threat-type tag from event
        # Threat-type only exists at ATTRIBUTE level (already handled in _build_attribute_tags)
        # Event should not be "labeled" as malware/phishing/etc.
        # because event only represents "set of IOCs collected from source X", not "malware event"
        
        return tag_names
    
    def _load_malware_families(self) -> List[str]:
        """
        Load malware families from YAML config
        
        ✅ FIX: Instead of hard-coding, load from config for easier extension and updates
        
        💡 UPGRADE SUGGESTION: Can integrate MISP Galaxy (malware-family) later
        
        Returns:
            List of malware family names
        """
        # Find config file in configs directory
        config_file = Path(__file__).parent.parent.parent / "configs" / "misp_config.yaml"
        if config_file.exists():
            try:
                with open(config_file, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f) or {}
                    families = config.get("malware_families", [])
                    if families:
                        logger.debug(f"Loaded {len(families)} malware families from config")
                        return families
            except Exception as e:
                logger.warning(f"Cannot load malware families from config: {e}")
        
        # Fallback: Default list (if no config)
        logger.debug("Using default malware families list")
        return [
            "mirai", "emotet", "trickbot", "ryuk", "wannacry", "notpetya",
            "cobaltstrike", "metasploit", "empire", "powershell-empire",
            "qakbot", "icedid", "conti", "lockbit", "revil", "blackmatter",
            "lazarus", "apt28", "apt29", "apt1", "apt10", "fancy-bear",
            "cozy-bear", "sandworm", "equation-group", "turla", "duqu",
            "stuxnet", "flame", "havex", "darkhotel", "zeus", "spyeye",
            "citadel", "dridex", "ursnif", "gozi", "tinba", "ramnit",
            "shylock", "zeus-p2p", "gameover-zeus", "cryptolocker",
            "teslacrypt", "locky", "cerber", "spora", "petya", "badrabbit"
        ]
        
    def _extract_malware_family(self, ioc: IOC) -> Optional[str]:
        """
        Extract malware family from IOC (from tags, description, or enrichment data)
        
        ✅ FIX: Use malware_families from config instead of hard-coding
        
        Args:
            ioc: IOC object
        
        Returns:
            Malware family name (normalized) or None
        """
        # Search in tags
        if ioc.tags:
            for tag in ioc.tags:
                if tag and isinstance(tag, str):
                    tag_lower = tag.lower()
                    for family in self.malware_families:
                        if family in tag_lower:
                            return family
        
        # Search in description
        if ioc.description:
            desc_lower = ioc.description.lower()
            for family in self.malware_families:
                if family in desc_lower:
                    return family
        
        # Search in source_metadata (e.g.: OTX pulse title)
        if ioc.source_metadata:
            metadata_text = str(ioc.source_metadata).lower()
            for family in self.malware_families:
                if family in metadata_text:
                    return family
        
        # Search in enrichment_data (e.g.: VirusTotal names)
        if ioc.enrichment_data and "virustotal" in ioc.enrichment_data:
            vt_data = ioc.enrichment_data["virustotal"]
            if isinstance(vt_data, dict) and "names" in vt_data:
                names_text = " ".join(vt_data["names"]).lower()
                for family in self.malware_families:
                    if family in names_text:
                        return family
        
        return None
    
    def _build_attribute_tags(self, ioc: IOC) -> List[str]:
        """
        Build list of tags for attribute (detailed level - for detection and blocking)
        
        Args:
            ioc: IOC object
        
        Returns:
            List of tag names
        """
        tag_names = []
        
        # 1. Threat type tag (required) - but normalize to shorter tag
        threat_type_value = ioc.threat_type.value if hasattr(ioc.threat_type, 'value') else str(ioc.threat_type)
        
        # Map threat type to short tag (easy to use for SIEM/IDS)
        threat_type_mapping = {
            "malware": "malware",
            "command-and-control": "c2",
            "phishing": "phishing",
            "brute-force": "brute-force",
            "exploit": "exploit",
            "scanning": "scanning",
            "spam": "spam",
            "unknown": None  # Don't add unknown tag
        }
        threat_tag = threat_type_mapping.get(threat_type_value)
        if threat_tag:
            tag_names.append(threat_tag)
        
        # 2. Malware family tag (if found) - very important for detection
        # Note: Galaxy cluster will be attached separately, not as tag
        malware_family = self._extract_malware_family(ioc)
        if malware_family:
            # Add simple tag (backward compatible)
            tag_names.append(malware_family)
            # Galaxy cluster will be attached via _attach_malware_family_galaxy method
        
        # 3. Confidence tag (if confidence > 0) - to prioritize blocking
        # ✅ FIX: Only use confidence:high/medium/low (remove redundant with high-confidence)
        if ioc.confidence > 0:
            confidence_tag = self._get_confidence_tag(ioc.confidence)
            tag_names.append(confidence_tag)
            # ❌ REMOVE: Don't add high-confidence/medium-confidence/low-confidence anymore
            # Because already have confidence:high/medium/low (avoid redundancy)
        
        # 4. Threat actor tag (if found)
        threat_actor = self._extract_threat_actor(ioc)
        if threat_actor:
            tag_names.append(f"threat-actor:{threat_actor}")
        
        # 5. Tags from IOC (if available) - keep original tags from collector
        if ioc.tags:
            for tag in ioc.tags:
                if tag and isinstance(tag, str):
                    # Normalize tag
                    normalized_tag = tag.lower().replace("_", "-").replace(" ", "-")
                    # Only add if not already in list and not generic tag
                    if normalized_tag not in tag_names and not normalized_tag.startswith("source:"):
                        tag_names.append(normalized_tag)
        
        # 6. Add tag based on enrichment data (if available)
        if ioc.enrichment_data:
            # VirusTotal reputation
            if "virustotal" in ioc.enrichment_data:
                vt_data = ioc.enrichment_data["virustotal"]
                if isinstance(vt_data, dict):
                    malicious_count = vt_data.get("malicious", 0)
                    if malicious_count >= 10:
                        tag_names.append("vt-high-detections")
                    elif malicious_count >= 5:
                        tag_names.append("vt-medium-detections")
            
            # AbuseIPDB abuse confidence
            if "abuseipdb" in ioc.enrichment_data:
                abuse_data = ioc.enrichment_data["abuseipdb"]
                if isinstance(abuse_data, dict):
                    abuse_confidence = abuse_data.get("abuseConfidence", 0)
                    if abuse_confidence >= 75:
                        tag_names.append("abuseipdb-high-confidence")
        
        return tag_names
    
    def _attach_malware_family_galaxy(self, attribute_identifier: str, ioc: IOC) -> bool:
        """
        Attach malware-family galaxy cluster vào MISP attribute (sử dụng galaxies thay vì tags)
        
        Args:
            attribute_identifier: Attribute UUID hoặc ID
            ioc: IOC object
            
        Returns:
            True nếu attach thành công, False nếu không
        """
        if not self.misp or not attribute_identifier:
            return False
        
        malware_family = self._extract_malware_family(ioc)
        if not malware_family:
            logger.debug(f"No malware family found for IOC {ioc.value}")
            return False
        
        logger.info(f"Searching for galaxy cluster for malware family '{malware_family}' (IOC: {ioc.value})")
        
        try:
            # Find galaxy cluster from malware family name
            galaxy_cluster = self._find_galaxy_cluster(malware_family)
            if not galaxy_cluster:
                logger.warning(f"Galaxy cluster not found for malware family '{malware_family}' in MISP")
                return False
            
            # Get cluster ID or UUID
            cluster_id = None
            if isinstance(galaxy_cluster, dict):
                cluster_id = galaxy_cluster.get('id') or galaxy_cluster.get('uuid')
            else:
                cluster_id = getattr(galaxy_cluster, 'id', None) or getattr(galaxy_cluster, 'uuid', None)
            
            if not cluster_id:
                logger.warning(f"Galaxy cluster has no ID/UUID for '{malware_family}'")
                return False
            
            # Attach galaxy cluster to attribute using MISP API
            # MISP API endpoint: POST /attributes/{id}/galaxies with body containing galaxy cluster
            try:
                logger.info(f"Attaching galaxy cluster '{malware_family}' (ID: {cluster_id}) to attribute {attribute_identifier}")
                
                # Use PyMISP API to attach galaxy cluster
                # PyMISP may have method attach_galaxy_cluster or attach_galaxy
                if hasattr(self.misp, 'attach_galaxy_cluster'):
                    # Method attach_galaxy_cluster(attribute_id, galaxy_cluster_id)
                    result = self.misp.attach_galaxy_cluster(attribute_identifier, cluster_id)
                    if result:
                        logger.info(f"Successfully attached galaxy cluster '{malware_family}' (ID: {cluster_id}) to attribute {attribute_identifier}")
                        return True
                elif hasattr(self.misp, 'attach_galaxy'):
                    # Method attach_galaxy(attribute_id, galaxy_cluster_id)
                    result = self.misp.attach_galaxy(attribute_identifier, cluster_id)
                    if result:
                        logger.info(f"Successfully attached galaxy cluster '{malware_family}' (ID: {cluster_id}) to attribute {attribute_identifier}")
                        return True
                else:
                    # Fallback: Use API directly
                    # MISP API: POST /attributes/{id}/galaxies with body: {"Galaxy": {"id": cluster_id}}
                    import requests
                    url = f"{self.url.rstrip('/')}/attributes/{attribute_identifier}/galaxies"
                    headers = {
                        'Authorization': self.misp.key,
                        'Accept': 'application/json',
                        'Content-Type': 'application/json'
                    }
                    data = {
                        "Galaxy": {
                            "id": cluster_id
                        }
                    }
                    response = requests.post(url, headers=headers, json=data, verify=False)
                    
                    if response and hasattr(response, 'status_code') and response.status_code in [200, 201]:
                        logger.info(f"Successfully attached galaxy cluster '{malware_family}' (ID: {cluster_id}) to attribute {attribute_identifier}")
                        return True
                    else:
                        status_code = getattr(response, 'status_code', 'Unknown') if response else 'None'
                        response_text = getattr(response, 'text', '') if response else ''
                        logger.warning(f"Failed to attach galaxy cluster '{malware_family}' to attribute {attribute_identifier} (status: {status_code}, response: {response_text[:200]})")
                        return False
            except Exception as e:
                logger.error(f"Error attaching galaxy cluster '{malware_family}' to attribute {attribute_identifier}: {e}", exc_info=True)
                return False
            
        except Exception as e:
            logger.error(f"Error finding/attaching galaxy cluster for '{malware_family}': {e}", exc_info=True)
            return False
    
    def _find_galaxy_cluster(self, malware_family: str) -> Optional[dict]:
        """
        Tìm galaxy cluster từ malware family name
        
        Args:
            malware_family: Tên malware family (ví dụ: "mirai", "emotet")
            
        Returns:
            Galaxy cluster dict hoặc None nếu không tìm thấy
        """
        if not self.misp:
            return None
        
        try:
            search_term = malware_family.lower()
            
            # Tìm galaxy cluster trong MISP Galaxy malware-family
            # Sử dụng MISP API để search
            try:
                # Search galaxy clusters bằng API
                # GET /galaxy_clusters/index?searchall={search_term}&galaxy_type=malware-family
                params = {
                    'searchall': search_term,
                    'galaxy_type': 'malware-family'
                }
                
                # Sử dụng PyMISP API để search
                if hasattr(self.misp, 'search_galaxy_clusters'):
                    clusters = self.misp.search_galaxy_clusters(**params)
                elif hasattr(self.misp, 'get'):
                    response = self.misp.get('galaxy_clusters/index', params=params)
                    if response and hasattr(response, 'status_code') and response.status_code == 200:
                        clusters_data = response.json() if hasattr(response, 'json') else response
                        clusters = clusters_data.get('GalaxyCluster', []) if isinstance(clusters_data, dict) else []
                    else:
                        clusters = []
                elif hasattr(self.misp, '_make_request'):
                    response = self.misp._make_request('GET', 'galaxy_clusters/index', params=params)
                    if response and hasattr(response, 'status_code') and response.status_code == 200:
                        clusters_data = response.json() if hasattr(response, 'json') else response
                        clusters = clusters_data.get('GalaxyCluster', []) if isinstance(clusters_data, dict) else []
                    else:
                        clusters = []
                else:
                    # Fallback: Sử dụng requests trực tiếp
                    import requests
                    url = f"{self.url.rstrip('/')}/galaxy_clusters/index"
                    headers = {
                        'Authorization': self.misp.key,
                        'Accept': 'application/json'
                    }
                    response = requests.get(url, headers=headers, params=params, verify=False)
                    if response.status_code == 200:
                        clusters_data = response.json()
                        clusters = clusters_data.get('GalaxyCluster', [])
                    else:
                        clusters = []
                
                # Tìm cluster phù hợp nhất (exact match hoặc contains)
                for cluster in clusters:
                    if isinstance(cluster, dict):
                        cluster_value = cluster.get('value', '').lower()
                        cluster_tag = cluster.get('tag_name', '').lower()
                    else:
                        cluster_value = getattr(cluster, 'value', '').lower()
                        cluster_tag = getattr(cluster, 'tag_name', '').lower()
                    
                    # Exact match hoặc contains trong value hoặc tag
                    if (search_term == cluster_value or 
                        search_term in cluster_value or 
                        search_term in cluster_tag):
                        logger.debug(f"Found galaxy cluster for '{malware_family}': {cluster_value}")
                        return cluster if isinstance(cluster, dict) else cluster.__dict__
                
                logger.debug(f"Galaxy cluster not found for '{malware_family}' in search results")
                return None
                
            except Exception as e:
                logger.debug(f"Error searching galaxy cluster: {e}")
                return None
                
        except Exception as e:
            logger.warning(f"Error finding galaxy cluster for '{malware_family}': {e}")
            return None
    
    def _should_set_to_ids(self, ioc: IOC) -> bool:
        """
        Decide whether to set to_ids=True for attribute
        
        to_ids=True when:
        - Confidence >= 0.7 (high confidence)
        - Threat type is not UNKNOWN or SCANNING
        
        Args:
            ioc: IOC object
        
        Returns:
            True if should set to_ids=True, False if not
        """
        # High confidence (>= 0.7 = 70%)
        has_high_confidence = ioc.confidence >= 0.7
        
        # Threat type is not UNKNOWN or SCANNING
        is_actionable = ioc.threat_type not in [ThreatType.UNKNOWN, ThreatType.SCANNING]
        
        return has_high_confidence and is_actionable
    
