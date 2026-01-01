"""
Whitelist Filter - Filter IOCs by whitelist
"""
from typing import List, Set, Pattern
from pathlib import Path
import yaml
import re
import ipaddress
from loguru import logger

from src.models.ioc import IOC, IOCType


class WhitelistFilter:
    """Filter IOCs based on whitelist"""
    
    def __init__(self, whitelist_file: str = "configs/whitelist.yaml"):
        """
        Initialize whitelist filter
        
        Args:
            whitelist_file: Path to whitelist file
        """
        self.whitelist_file = Path(whitelist_file)
        
        # Exact matches (backward compatible)
        self.whitelist_ips: Set[str] = set()
        self.whitelist_domains: Set[str] = set()
        self.whitelist_hashes: Set[str] = set()
        
        # CIDR networks (compiled ipaddress.IPv4Network/IPv6Network objects)
        self.whitelist_ip_cidrs: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        
        # Regex patterns (compiled Pattern objects)
        self.whitelist_domain_regexes: List[Pattern] = []
        
        self._load_whitelist()
    
    def _load_whitelist(self):
        """Load whitelist from file with CIDR and Regex support"""
        if not self.whitelist_file.exists():
            logger.warning(f"Whitelist file does not exist: {self.whitelist_file}")
            return
        
        try:
            with open(self.whitelist_file, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f) or {}
            
            # Load IPs - separate exact IP and CIDR
            ip_entries = data.get("ips") or []
            for ip_entry in ip_entries:
                ip_str = str(ip_entry).strip()
                if '/' in ip_str:
                    # CIDR notation
                    try:
                        network = ipaddress.ip_network(ip_str, strict=False)
                        self.whitelist_ip_cidrs.append(network)
                        logger.debug(f"Loaded CIDR: {ip_str}")
                    except ValueError as e:
                        logger.warning(f"Invalid CIDR {ip_str}: {e}")
                else:
                    # Exact IP
                    try:
                        # Validate IP format
                        ipaddress.ip_address(ip_str)
                        self.whitelist_ips.add(ip_str.lower())
                    except ValueError:
                        logger.warning(f"Invalid IP format: {ip_str}")
            
            # Load domains - separate exact domain and regex
            domain_entries = data.get("domains") or []
            for domain_entry in domain_entries:
                domain_str = str(domain_entry).strip()
                # Check if regex pattern (starts and ends with /)
                if domain_str.startswith('/') and domain_str.endswith('/'):
                    # Regex pattern: /pattern/
                    pattern_str = domain_str[1:-1]  # Remove leading/trailing /
                    try:
                        compiled_pattern = re.compile(pattern_str, re.IGNORECASE)
                        self.whitelist_domain_regexes.append(compiled_pattern)
                        logger.debug(f"Loaded domain regex: {pattern_str}")
                    except re.error as e:
                        logger.warning(f"Invalid regex pattern {pattern_str}: {e}")
                elif domain_str.startswith('^') or '*' in domain_str or '+' in domain_str or '?' in domain_str or '[' in domain_str:
                    # May be regex but no delimiter, try to compile
                    try:
                        compiled_pattern = re.compile(domain_str, re.IGNORECASE)
                        self.whitelist_domain_regexes.append(compiled_pattern)
                        logger.debug(f"Loaded domain regex (auto-detected): {domain_str}")
                    except re.error:
                        # Not valid regex, treat as exact domain
                        self.whitelist_domains.add(domain_str.lower())
                else:
                    # Exact domain
                    self.whitelist_domains.add(domain_str.lower())
            
            # Load hashes (exact match only)
            self.whitelist_hashes = set(str(h).lower().strip() for h in (data.get("hashes") or []))
            
            logger.info(f"Loaded whitelist: {len(self.whitelist_ips)} exact IPs, "
                       f"{len(self.whitelist_ip_cidrs)} CIDR ranges, "
                       f"{len(self.whitelist_domains)} exact domains, "
                       f"{len(self.whitelist_domain_regexes)} domain regexes, "
                       f"{len(self.whitelist_hashes)} hashes")
        except Exception as e:
            logger.error(f"Error loading whitelist: {e}")
    
    def filter(self, iocs: List[IOC]) -> List[IOC]:
        """
        Filter IOCs based on whitelist
        
        Args:
            iocs: List of IOCs
        
        Returns:
            List of IOCs not in whitelist
        """
        filtered = []
        
        for ioc in iocs:
            if not self._is_whitelisted(ioc):
                filtered.append(ioc)
        
        removed = len(iocs) - len(filtered)
        if removed > 0:
            logger.info(f"Filtered {removed} IOCs from whitelist")
        
        return filtered
    
    def _is_whitelisted(self, ioc: IOC) -> bool:
        """
        Check if IOC is in whitelist
        Supports exact match, CIDR (for IP), and regex (for domain)
        
        Args:
            ioc: IOC to check
        
        Returns:
            True if in whitelist, False if not
        """
        if ioc.type == IOCType.IP:
            return self._is_ip_whitelisted(ioc.value)
        elif ioc.type == IOCType.DOMAIN:
            return self._is_domain_whitelisted(ioc.value)
        elif ioc.type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]:
            return self._is_hash_whitelisted(ioc.value)
        
        return False
    
    def _is_ip_whitelisted(self, ip_value: str) -> bool:
        """
        Check if IP is in whitelist (exact match or CIDR)
        
        Args:
            ip_value: IP value to check
        
        Returns:
            True if in whitelist
        """
        try:
            ip_obj = ipaddress.ip_address(ip_value)
            
            # 1. Check exact match
            if ip_value.lower() in self.whitelist_ips:
                return True
            
            # 2. Check CIDR ranges
            for network in self.whitelist_ip_cidrs:
                if ip_obj in network:
                    return True
            
            return False
        except ValueError:
            # Invalid IP format
            logger.debug(f"Invalid IP format in whitelist check: {ip_value}")
            return False
    
    def _is_domain_whitelisted(self, domain_value: str) -> bool:
        """
        Check if domain is in whitelist (exact match, subdomain, or regex)
        
        Args:
            domain_value: Domain value to check
        
        Returns:
            True if in whitelist
        """
        domain_lower = domain_value.lower()
        
        # 1. Check exact match
        if domain_lower in self.whitelist_domains:
            return True
        
        # 2. Check subdomain (exact domain in whitelist is suffix)
        for whitelist_domain in self.whitelist_domains:
            if domain_lower == whitelist_domain or domain_lower.endswith(f".{whitelist_domain}"):
                return True
        
        # 3. Check regex patterns
        for pattern in self.whitelist_domain_regexes:
            if pattern.search(domain_lower):
                return True
        
        return False
    
    def _is_hash_whitelisted(self, hash_value: str) -> bool:
        """
        Check if hash is in whitelist (exact match only)
        
        Args:
            hash_value: Hash value to check
        
        Returns:
            True if in whitelist
        """
        return hash_value.lower() in self.whitelist_hashes

