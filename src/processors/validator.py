"""
Validator - Kiểm tra tính hợp lệ của IOC
"""
from typing import List
from loguru import logger
import ipaddress
import re
import validators
from urllib.parse import urlparse

from src.models.ioc import IOC, IOCType


class IOCValidator:
    """Validator cho IOC"""
    
    @staticmethod
    def validate(ioc: IOC) -> bool:
        """
        Kiểm tra tính hợp lệ của IOC
        
        Args:
            ioc: IOC cần validate
        
        Returns:
            True nếu hợp lệ, False nếu không
        """
        try:
            if not ioc.value or not ioc.type:
                return False
            
            if ioc.type == IOCType.IP:
                return IOCValidator._validate_ip(ioc.value)
            elif ioc.type == IOCType.DOMAIN:
                return IOCValidator._validate_domain(ioc.value)
            elif ioc.type == IOCType.URL:
                return IOCValidator._validate_url(ioc.value)
            elif ioc.type == IOCType.EMAIL:
                return IOCValidator._validate_email(ioc.value)
            elif ioc.type == IOCType.HASH_MD5:
                return IOCValidator._validate_md5(ioc.value)
            elif ioc.type == IOCType.HASH_SHA1:
                return IOCValidator._validate_sha1(ioc.value)
            elif ioc.type == IOCType.HASH_SHA256:
                return IOCValidator._validate_sha256(ioc.value)
            else:
                return False
        except Exception as e:
            logger.warning(f"Loi khi validate IOC {ioc.value}: {e}")
            return False
    
    @staticmethod
    def validate_batch(iocs: List[IOC]) -> List[IOC]:
        """
        Validate một batch IOC, chỉ trả về những IOC hợp lệ
        
        Args:
            iocs: List các IOC
        
        Returns:
            List các IOC hợp lệ
        """
        return [ioc for ioc in iocs if IOCValidator.validate(ioc)]
    
    @staticmethod
    def _validate_ip(ip: str) -> bool:
        """Validate IP address"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def _validate_domain(domain: str) -> bool:
        """Validate domain"""
        # Loại bỏ http://, https://
        domain = re.sub(r'^https?://', '', domain)
        domain = domain.split('/')[0]
        
        if validators.domain(domain):
            return True
        
        # Fallback: regex check
        pattern = r'^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$'
        return bool(re.match(pattern, domain.lower()))
    
    @staticmethod
    def _validate_url(url: str) -> bool:
        """Validate URL"""
        return validators.url(url) is True
    
    @staticmethod
    def _validate_email(email: str) -> bool:
        """Validate email"""
        return validators.email(email) is True
    
    @staticmethod
    def _validate_md5(hash_value: str) -> bool:
        """Validate MD5 hash"""
        return bool(re.match(r'^[a-f0-9]{32}$', hash_value.lower()))
    
    @staticmethod
    def _validate_sha1(hash_value: str) -> bool:
        """Validate SHA1 hash"""
        return bool(re.match(r'^[a-f0-9]{40}$', hash_value.lower()))
    
    @staticmethod
    def _validate_sha256(hash_value: str) -> bool:
        """Validate SHA256 hash"""
        return bool(re.match(r'^[a-f0-9]{64}$', hash_value.lower()))

