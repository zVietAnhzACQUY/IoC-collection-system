"""
IOC (Indicators of Compromise) Data Model
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field, validator, HttpUrl


class IOCType(str, Enum):
    """Các loại IOC"""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "md5"
    HASH_SHA1 = "sha1"
    HASH_SHA256 = "sha256"
    EMAIL = "email"
    FILE = "file"


class ThreatType(str, Enum):
    """Loại mối đe dọa - bộ này ăn khớp MISP / SOC / báo cáo học thuật"""
    UNKNOWN = "unknown"
    MALWARE = "malware"
    PHISHING = "phishing"
    C2 = "command-and-control"
    SCANNING = "scanning"
    BRUTE_FORCE = "brute-force"
    EXPLOIT = "exploit"
    SPAM = "spam"


class IOC(BaseModel):
    """Model cho IOC"""
    id: Optional[str] = None
    value: str = Field(..., description="Giá trị IOC (IP, domain, hash, etc.)")
    type: IOCType = Field(..., description="Loại IOC")
    threat_type: ThreatType = Field(default=ThreatType.UNKNOWN, description="Loại mối đe dọa chính (primary)")
    threat_labels: List[ThreatType] = Field(default_factory=list, description="Danh sách tất cả các nhãn mối đe dọa (multiple signals)")
    
    # Nguồn thu thập
    source: str = Field(..., description="Nguồn thu thập chính (AbuseIPDB, OTX, etc.)")
    sources: List[str] = Field(default_factory=list, description="Danh sách tất cả nguồn đã thu thập IoC này (cross-verification)")
    source_id: Optional[str] = Field(None, description="ID từ nguồn gốc")
    
    # Metadata
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    confidence: float = Field(default=-1.0, ge=-1.0, le=1.0, description="Độ tin cậy (-1 = không có, 0-1 = có score)")
    
    # Thông tin bổ sung
    description: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    
    # Source metadata - dữ liệu từ collectors gốc (không phải enrichment)
    source_metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata từ collector gốc")
    
    # Enrichment data - chỉ chứa dữ liệu từ enrichment APIs (virustotal, abuseipdb)
    enrichment_data: Dict[str, Any] = Field(default_factory=dict, description="Dữ liệu từ enrichment APIs")
    
    # Timestamps
    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)
    
    @validator('value')
    def validate_value(cls, v, values):
        """Validate giá trị IOC theo loại"""
        if 'type' in values:
            ioc_type = values['type']
            if ioc_type == IOCType.IP:
                import ipaddress
                try:
                    ipaddress.ip_address(v)
                except ValueError:
                    raise ValueError(f"Invalid IP address: {v}")
            elif ioc_type == IOCType.DOMAIN:
                if not v or len(v) > 253:
                    raise ValueError(f"Invalid domain: {v}")
            elif ioc_type in [IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256]:
                if ioc_type == IOCType.HASH_MD5 and len(v) != 32:
                    raise ValueError(f"MD5 hash must be 32 characters: {v}")
                elif ioc_type == IOCType.HASH_SHA1 and len(v) != 40:
                    raise ValueError(f"SHA1 hash must be 40 characters: {v}")
                elif ioc_type == IOCType.HASH_SHA256 and len(v) != 64:
                    raise ValueError(f"SHA256 hash must be 64 characters: {v}")
        return v
    
    def clean_enrichment_data(self):
        """
        Làm sạch enrichment_data: chỉ giữ lại virustotal và abuseipdb
        Dữ liệu từ collectors gốc đã được chuyển sang source_metadata, không còn trong enrichment_data
        Nếu rỗng thì để {} (empty dict) vì database cần dict, không phải None
        """
        if not self.enrichment_data:
            self.enrichment_data = {}
            return
        
        cleaned = {}
        
        # Chỉ giữ lại virustotal và abuseipdb (từ enrichment APIs)
        if "virustotal" in self.enrichment_data:
            vt_data = self.enrichment_data["virustotal"]
            if vt_data:  # Chỉ thêm nếu có dữ liệu
                cleaned["virustotal"] = vt_data
        
        if "abuseipdb" in self.enrichment_data:
            abuse_data = self.enrichment_data["abuseipdb"]
            if abuse_data:  # Chỉ thêm nếu có dữ liệu
                cleaned["abuseipdb"] = abuse_data
        
        # Nếu rỗng thì để {} (empty dict)
        self.enrichment_data = cleaned
    
    def to_dict(self, exclude_none: bool = False):
        """
        Convert IOC to dict với enrichment_data đã được clean
        Loại bỏ các trường domain, host, hostnames
        
        ✅ FIX: Đảm bảo threat_labels được serialize thành string values
        """
        # Clean enrichment_data
        original_enrichment = self.enrichment_data.copy() if self.enrichment_data else {}
        self.clean_enrichment_data()
        
        # Serialize với Pydantic dict() hoặc model_dump()
        try:
            # Thử Pydantic v2
            result = self.model_dump(exclude_none=exclude_none)
        except AttributeError:
            # Fallback cho Pydantic v1
            result = self.dict(exclude_none=exclude_none)
        
        # Restore original để không ảnh hưởng đến object
        self.enrichment_data = original_enrichment
        
        # ✅ FIX: Serialize threat_labels thành string values (nếu là enum)
        if "threat_labels" in result and result["threat_labels"]:
            result["threat_labels"] = [
                label.value if isinstance(label, ThreatType) else str(label)
                for label in result["threat_labels"]
            ]
        
        # ✅ FIX: Serialize threat_type thành string value (nếu là enum)
        if "threat_type" in result and isinstance(result["threat_type"], ThreatType):
            result["threat_type"] = result["threat_type"].value
        
        # Xử lý source_metadata và enrichment_data - set None nếu rỗng
        if "source_metadata" in result:
            if not result["source_metadata"] or (isinstance(result["source_metadata"], dict) and len(result["source_metadata"]) == 0):
                result["source_metadata"] = None
        
        if "enrichment_data" in result:
            if not result["enrichment_data"] or (isinstance(result["enrichment_data"], dict) and len(result["enrichment_data"]) == 0):
                result["enrichment_data"] = None
        
        # Loại bỏ các trường domain, host, hostnames nếu có
        result.pop("domain", None)
        result.pop("host", None)
        result.pop("hostnames", None)
        
        return result
    
    class Config:
        use_enum_values = True
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }


class CollectionResult(BaseModel):
    """
    Kết quả thu thập
    
    ✅ FIX: Tách failed_requests và failed_parses để tracking chính xác hơn
    - failed: Tổng số lỗi (backward compatibility)
    - failed_requests: Số request bị fail (network, API errors)
    - failed_parses: Số parse bị fail (JSON decode, parsing errors)
    """
    source: str
    total_collected: int
    successful: int
    failed: int = 0  # Backward compatibility - tổng số lỗi
    failed_requests: int = Field(default=0, description="Số request bị fail (network, API errors)")
    failed_parses: int = Field(default=0, description="Số parse bị fail (JSON decode, parsing errors)")
    errors: List[str] = Field(default_factory=list)
    iocs: List[IOC] = Field(default_factory=list)
    collection_time: datetime = Field(default_factory=datetime.now)
    duration_seconds: float = 0.0


class ProcessingResult(BaseModel):
    """Kết quả xử lý"""
    total_input: int
    normalized: int
    validated: int
    deduplicated: int
    whitelist_filtered: int
    final_count: int
    iocs: List[IOC] = Field(default_factory=list)
    processing_time: datetime = Field(default_factory=datetime.now)
    duration_seconds: float = 0.0

