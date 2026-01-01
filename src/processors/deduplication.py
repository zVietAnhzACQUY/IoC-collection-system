"""
Deduplication - Loại bỏ IoC trùng lặp
"""
from typing import List, Dict, Set, Tuple
from loguru import logger
from datetime import datetime

from src.models.ioc import IOC, IOCType


class IOCDeduplicator:
    """Deduplicator cho IOC - loại bỏ trùng lặp và merge metadata"""
    
    @staticmethod
    def deduplicate(iocs: List[IOC]) -> List[IOC]:
        """
        Loại bỏ IoC trùng lặp dựa trên value và type, đồng thời merge metadata
        
        Nếu có nhiều IOC cùng value và type:
        1. Chọn IOC tốt nhất dựa trên: confidence > created_at > số lượng tags
        2. Merge metadata từ các IOC khác: tags, source_metadata, enrichment_data
        
        Args:
            iocs: List các IOC
        
        Returns:
            List các IOC không trùng lặp (đã merge metadata)
        """
        # Key là tuple (type, value) - value đã được normalize nên không cần .lower()
        seen: Dict[Tuple[IOCType, str], IOC] = {}
        
        for ioc in iocs:
            # Khởi tạo sources list nếu chưa có (backward compatibility)
            # Đảm bảo sources luôn là list, không phải None
            if not hasattr(ioc, 'sources') or not ioc.sources:
                ioc.sources = [ioc.source] if ioc.source else []
            elif not isinstance(ioc.sources, list):
                ioc.sources = [ioc.sources] if ioc.sources else []
            elif ioc.source and ioc.source not in ioc.sources:
                # Đảm bảo source chính có trong sources list
                ioc.sources.append(ioc.source)
            
            # Tạo key duy nhất: tuple (type, value)
            key = (ioc.type, ioc.value)
            
            if key not in seen:
                seen[key] = ioc
            else:
                # So sánh và quyết định IOC nào là base (tốt hơn)
                existing = seen[key]
                base_ioc, merge_ioc = IOCDeduplicator._select_base_ioc(existing, ioc)
                
                # Merge metadata từ IOC còn lại vào base IOC (bao gồm sources)
                merged_ioc = IOCDeduplicator._merge_ioc_metadata(base_ioc, merge_ioc)
                seen[key] = merged_ioc
        
        result = list(seen.values())
        
        # Thống kê cross-verification
        multi_source_count = sum(1 for ioc in result if hasattr(ioc, 'sources') and len(ioc.sources) > 1)
        total_sources = sum(len(ioc.sources) if hasattr(ioc, 'sources') and ioc.sources else 1 for ioc in result)
        
        logger.info(
            f"Deduplication: {len(iocs)} -> {len(result)} IoC "
            f"({multi_source_count} IoC co cross-verification tu {total_sources} nguon)"
        )
        
        return result
    
    @staticmethod
    def _select_base_ioc(ioc1: IOC, ioc2: IOC) -> Tuple[IOC, IOC]:
        """
        Chọn IOC tốt hơn làm base dựa trên:
        1. Confidence cao hơn
        2. Nếu cùng confidence: created_at mới hơn
        3. Nếu cùng created_at: số lượng tags nhiều hơn
        
        Returns:
            Tuple (base_ioc, merge_ioc)
        """
        # Ưu tiên confidence cao hơn
        if ioc1.confidence > ioc2.confidence:
            return ioc1, ioc2
        elif ioc2.confidence > ioc1.confidence:
            return ioc2, ioc1
        
        # Nếu cùng confidence, giữ IOC mới hơn
        if ioc1.created_at > ioc2.created_at:
            return ioc1, ioc2
        elif ioc2.created_at > ioc1.created_at:
            return ioc2, ioc1
        
        # Nếu cùng created_at, giữ IOC có nhiều tags hơn
        if len(ioc1.tags) >= len(ioc2.tags):
            return ioc1, ioc2
        else:
            return ioc2, ioc1
    
    @staticmethod
    def _merge_ioc_metadata(base: IOC, other: IOC) -> IOC:
        """
        Merge metadata từ other IOC vào base IOC
        
        Merge:
        - tags: union (loại bỏ duplicate)
        - source_metadata: merge dict (giữ key mới nhất nếu conflict)
        - enrichment_data: merge dict (giữ key mới nhất nếu conflict)
        - references: union (loại bỏ duplicate)
        - description: giữ cái tốt hơn (không null, dài hơn)
        - first_seen: giữ sớm nhất
        - last_seen: giữ mới nhất
        
        Returns:
            IOC mới với metadata đã merge (không thay đổi base object)
        """
        # Tạo copy để không modify base
        # Pydantic v2 dùng model_copy(), v1 dùng dict() rồi tạo lại
        try:
            merged = base.model_copy(deep=True)
        except AttributeError:
            # Fallback cho Pydantic v1
            merged = IOC(**base.dict())
        
        # Merge sources: union - QUAN TRỌNG: giữ lại cross-verification
        # Đảm bảo sources luôn là list, không phải None
        base_sources = base.sources if (hasattr(base, 'sources') and base.sources) else ([base.source] if base.source else [])
        other_sources = other.sources if (hasattr(other, 'sources') and other.sources) else ([other.source] if other.source else [])
        if not isinstance(base_sources, list):
            base_sources = [base_sources] if base_sources else []
        if not isinstance(other_sources, list):
            other_sources = [other_sources] if other_sources else []
        merged_sources = list(dict.fromkeys(base_sources + other_sources))  # Loại bỏ duplicate, giữ thứ tự
        merged.sources = merged_sources
        
        # Cập nhật confidence dựa trên số lượng sources (cross-verification boost)
        # Nếu IoC xuất hiện từ nhiều nguồn uy tín, tăng confidence
        source_count = len(merged_sources)
        if source_count >= 3:
            # 3+ nguồn = rất đáng tin, set confidence cao
            merged.confidence = max(merged.confidence, 0.95)
        elif source_count >= 2:
            # 2 nguồn = đáng tin, tăng confidence
            merged.confidence = max(merged.confidence, min(base.confidence, other.confidence) * 1.2)
            merged.confidence = min(merged.confidence, 1.0)  # Cap at 1.0
        
        # Merge tags: union, loại bỏ duplicate, giữ thứ tự
        merged_tags = list(dict.fromkeys(base.tags + other.tags))  # dict.fromkeys giữ thứ tự
        merged.tags = merged_tags
        
        # Merge source_metadata: merge dict
        # Lưu metadata từ mỗi source riêng biệt để giữ thông tin chi tiết
        merged_metadata = base.source_metadata.copy()
        other_source = other.source
        
        # Đảm bảo other_source có trong merged_sources
        if other_source and other_source not in merged_sources:
            merged_sources.append(other_source)
            merged.sources = merged_sources  # Cập nhật lại sources list
        
        # Merge source_metadata: giữ metadata từ base, thêm metadata từ other nếu cần
        if other_source and other.source_metadata:
            # Merge trực tiếp (các key không nên conflict vì cùng schema)
            # Nếu có conflict, giữ metadata từ base (IOC tốt hơn)
            for key, value in other.source_metadata.items():
                if key not in merged_metadata or not merged_metadata[key]:
                    merged_metadata[key] = value
        merged.source_metadata = merged_metadata
        
        # Merge enrichment_data: merge dict (virustotal và abuseipdb không nên conflict)
        merged.enrichment_data = {**base.enrichment_data, **other.enrichment_data}
        
        # Merge references: union
        merged_references = list(dict.fromkeys(base.references + other.references))
        merged.references = merged_references
        
        # Description: giữ cái tốt hơn (không null, dài hơn)
        if not base.description and other.description:
            merged.description = other.description
        elif base.description and other.description:
            if len(other.description) > len(base.description):
                merged.description = other.description
        
        # first_seen: giữ sớm nhất
        if base.first_seen and other.first_seen:
            merged.first_seen = min(base.first_seen, other.first_seen)
        elif not base.first_seen and other.first_seen:
            merged.first_seen = other.first_seen
        
        # last_seen: giữ mới nhất
        if base.last_seen and other.last_seen:
            merged.last_seen = max(base.last_seen, other.last_seen)
        elif not base.last_seen and other.last_seen:
            merged.last_seen = other.last_seen
        elif base.last_seen and not other.last_seen:
            merged.last_seen = base.last_seen
        
        return merged
    
    @staticmethod
    def find_duplicates(iocs: List[IOC]) -> Dict[Tuple[IOCType, str], List[IOC]]:
        """
        Tìm các IOC trùng lặp
        
        Args:
            iocs: List các IOC
        
        Returns:
            Dict với key là tuple (type, value) và value là list các IOC trùng lặp
        """
        duplicates: Dict[Tuple[IOCType, str], List[IOC]] = {}
        
        for ioc in iocs:
            key = (ioc.type, ioc.value)
            if key not in duplicates:
                duplicates[key] = []
            duplicates[key].append(ioc)
        
        # Chỉ trả về những key có nhiều hơn 1 IOC
        return {k: v for k, v in duplicates.items() if len(v) > 1}

