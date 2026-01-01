"""
Normalizer - Normalize IOC data
"""
from typing import List, Tuple, Optional
from loguru import logger
import re
import ipaddress
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode

from src.models.ioc import IOC, IOCType


class IOCNormalizer:
    """Normalize IOC values"""
    
    @staticmethod
    def normalize(ioc: IOC) -> IOC:
        """
        Normalize an IOC
        
        Args:
            ioc: IOC to normalize
        
        Returns:
            Normalized IOC (may have changed type if wrong type detected)
        """
        try:
            # Type check - ensure ioc is IOC object, not string
            if not isinstance(ioc, IOC):
                logger.error(f"normalize() received {type(ioc)} instead of IOC object: {ioc}")
                # If string, cannot normalize, return None or raise
                raise TypeError(f"Expected IOC object, got {type(ioc)}: {ioc}")
            
            # Convert ioc.type from string to enum if needed (from JSON deserialize)
            if isinstance(ioc.type, str):
                try:
                    ioc.type = IOCType(ioc.type)
                except (ValueError, KeyError) as e:
                    logger.warning(f"Cannot convert type string '{ioc.type}' to IOCType enum for IOC {ioc.value}: {e}")
                    # Fallback: try to find appropriate type from value
                    detected_type, _ = IOCNormalizer._correct_type(ioc.value, IOCType.IP)
                    ioc.type = detected_type
                    logger.debug(f"Auto-detected type {detected_type} for IOC {ioc.value}")
            
            # Step 1: Refanging - restore standard form from defanged IOC
            refanged_value = IOCNormalizer._refang(ioc.value)
            
            # Step 2: Type Correction - auto-detect and fix IOC type if wrong
            corrected_type, corrected_value = IOCNormalizer._correct_type(refanged_value, ioc.type)
            if corrected_type != ioc.type:
                # Safe logging - handle both enum and string
                type_str = ioc.type.value if hasattr(ioc.type, 'value') else str(ioc.type)
                corrected_type_str = corrected_type.value if hasattr(corrected_type, 'value') else str(corrected_type)
                logger.debug(f"Type correction: {ioc.value} ({type_str}) -> {corrected_value} ({corrected_type_str})")
                ioc.type = corrected_type
            
            # Step 3: Normalize value according to corrected type
            normalized_value = IOCNormalizer._normalize_value(corrected_value, ioc.type)
            
            # Step 4: Additional normalization by type (lowercase, URL canonicalization)
            if ioc.type == IOCType.DOMAIN:
                # _normalize_value already lowercase, just ensure
                normalized_value = normalized_value.lower().strip()
            
            elif ioc.type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]:
                # _normalize_value already lowercase, just ensure
                normalized_value = normalized_value.lower().strip()
            
            elif ioc.type == IOCType.EMAIL:
                # _normalize_value already lowercase, just ensure
                normalized_value = normalized_value.lower().strip()
            
            elif ioc.type == IOCType.URL:
                # URL canonicalization with query parameter sorting
                normalized_value = IOCNormalizer._normalize_url(normalized_value)
            
            # Update value
            ioc.value = normalized_value
            
            return ioc
        except Exception as e:
            logger.warning(f"Error normalizing IOC {ioc.value}: {e}")
            return ioc
    
    @staticmethod
    def normalize_batch(iocs: List[IOC]) -> List[IOC]:
        """
        Normalize a batch of IOCs
        
        Args:
            iocs: List of IOCs
        
        Returns:
            List of normalized IOCs
        """
        normalized = []
        for ioc in iocs:
            try:
                normalized_ioc = IOCNormalizer.normalize(ioc)
                if normalized_ioc:
                    normalized.append(normalized_ioc)
            except Exception as e:
                logger.warning(f"Khong the normalize IOC {ioc if isinstance(ioc, IOC) else type(ioc)}: {e}")
                continue
        return normalized
    
    @staticmethod
    def _normalize_value(value: str, ioc_type) -> str:
        """Chuẩn hóa giá trị theo loại"""
        # Convert ioc_type từ string sang enum nếu cần
        if isinstance(ioc_type, str):
            try:
                ioc_type = IOCType(ioc_type)
            except (ValueError, KeyError):
                ioc_type = IOCType.IP  # Fallback
        
        value = value.strip()
        
        if ioc_type == IOCType.IP:
            # Chuẩn hóa IP: loại bỏ spaces
            try:
                ip = ipaddress.ip_address(value)
                return str(ip)
            except ValueError:
                return value
        elif ioc_type == IOCType.DOMAIN:
            # Loại bỏ http://, https://, www.
            value = re.sub(r'^https?://', '', value)
            value = re.sub(r'^www\.', '', value)
            value = value.split('/')[0]  # Loại bỏ path
            return value.lower().strip()
        elif ioc_type == IOCType.URL:
            return value.strip()
        else:
            return value.strip()
    
    @staticmethod
    def _refang(value: str) -> str:
        """
        Refanging - Khôi phục dạng chuẩn từ defanged IOC
        
        Xử lý các kỹ thuật defanging phổ biến:
        - [.] -> .
        - (.) -> .
        - [dot] -> .
        - [:] -> :
        - hxxp:// -> http://
        - hxxps:// -> https://
        - etc.
        
        Args:
            value: Giá trị IOC có thể đã bị defanged
        
        Returns:
            Giá trị đã được refang
        """
        if not value:
            return value
        
        refanged = value
        
        # Xử lý các pattern defanging phổ biến
        # [.] hoặc (.) -> .
        refanged = re.sub(r'\[\.\]|\(\.\)', '.', refanged)
        refanged = re.sub(r'\[dot\]', '.', refanged, flags=re.IGNORECASE)
        
        # [:] -> :
        refanged = re.sub(r'\[:\]', ':', refanged)
        
        # hxxp:// hoặc hxxps:// -> http:// hoặc https://
        refanged = re.sub(r'hxxps?://', lambda m: 'http' + ('s' if 's' in m.group(0) else '') + '://', refanged, flags=re.IGNORECASE)
        
        # [://] -> ://
        refanged = re.sub(r'\[://\]', '://', refanged)
        
        # (://) -> ://
        refanged = re.sub(r'\(://\)', '://', refanged)
        
        # Xử lý các ký tự trong ngoặc vuông hoặc tròn khác (chỉ loại bỏ nếu là ký tự đơn)
        # Ví dụ: 1[.]1[.]1[.]1 -> 1.1.1.1, nhưng [example] không nên bị thay đổi
        # Pattern này phức tạp hơn, chỉ xử lý các trường hợp phổ biến
        
        return refanged.strip()
    
    @staticmethod
    def _correct_type(value: str, current_type) -> Tuple[IOCType, str]:
        """
        Type Correction - Tự phát hiện và sửa loại IOC nếu sai
        
        Ví dụ:
        - DOMAIN với giá trị là IP -> IP
        - URL với giá trị là IP -> IP
        - DOMAIN với giá trị là email -> EMAIL
        
        Args:
            value: Giá trị IOC
            current_type: Loại IOC hiện tại (có thể là IOCType enum hoặc string)
        
        Returns:
            Tuple (corrected_type, corrected_value)
        """
        if not value:
            # Convert current_type sang enum nếu là string
            if isinstance(current_type, str):
                try:
                    current_type = IOCType(current_type)
                except (ValueError, KeyError):
                    current_type = IOCType.IP  # Fallback
            return current_type, value
        
        # Convert current_type sang enum nếu là string
        if isinstance(current_type, str):
            try:
                current_type = IOCType(current_type)
            except (ValueError, KeyError):
                current_type = IOCType.IP  # Fallback
        
        value = value.strip()
        
        # ✅ FIX: Kiểm tra URL trước (ưu tiên cao nhất) để tránh chuyển URL có IP hostname thành IP
        # Kiểm tra nếu là URL (có protocol)
        if re.match(r'^https?://', value, re.IGNORECASE):
            if current_type != IOCType.URL:
                return IOCType.URL, value
        
        # Kiểm tra nếu là email (có @ và domain hợp lệ)
        if '@' in value and not value.startswith('http'):
            # Regex đơn giản để check email format
            email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            if re.match(email_pattern, value):
                if current_type != IOCType.EMAIL:
                    return IOCType.EMAIL, value
        
        # ✅ FIX: Kiểm tra IP address sau cùng (chỉ khi không phải URL)
        # Tránh chuyển URL có IP hostname (như http://192.168.1.1/path) thành IP
        try:
            ipaddress.ip_address(value)
            # Nếu current type không phải IP, sửa lại
            # Nhưng chỉ khi không phải URL (đã check ở trên)
            if current_type != IOCType.IP and current_type != IOCType.URL:
                return IOCType.IP, value
        except ValueError:
            pass
        
        # Nếu không phát hiện type khác, giữ nguyên type hiện tại
        return current_type, value
    
    @staticmethod
    def _normalize_url(url: str) -> str:
        """
        Chuẩn hóa URL với canonicalization
        
        Bao gồm:
        - Loại bỏ fragment (#)
        - Sắp xếp query parameters theo thứ tự alphabet
        - Đảm bảo có scheme
        - Loại bỏ trailing slash (tùy chọn)
        
        Args:
            url: URL cần chuẩn hóa
        
        Returns:
            URL đã được canonicalize
        """
        url = url.strip()
        
        # Đảm bảo có scheme trước khi parse
        if not re.match(r'^https?://', url, re.IGNORECASE):
            url = 'https://' + url
        
        try:
            parsed = urlparse(url)
            
            # Loại bỏ fragment
            parsed = parsed._replace(fragment='')
            
            # Canonicalize query parameters: sắp xếp lại theo thứ tự alphabet
            if parsed.query:
                query_params = parse_qs(parsed.query, keep_blank_values=True)
                # Sắp xếp keys và values (convert list thành string)
                sorted_params = sorted(query_params.items())
                # Rebuild query string với sorted parameters
                sorted_query_pairs = []
                for key, values in sorted_params:
                    for value in sorted(values):
                        sorted_query_pairs.append((key, value))
                canonical_query = urlencode(sorted_query_pairs)
                parsed = parsed._replace(query=canonical_query)
            
            # Rebuild URL
            canonical_url = urlunparse(parsed)
            
            return canonical_url
        except Exception as e:
            logger.debug(f"Loi khi canonicalize URL {url}: {e}")
            # Fallback: chỉ loại bỏ fragment và đảm bảo có scheme
            if '#' in url:
                url = url.split('#')[0]
            return url.strip()

