"""
Logger configuration using loguru
"""
import sys
from pathlib import Path
from typing import Optional, Dict, Any
from loguru import logger


def setup_logger(
    log_level: str = "INFO",
    log_file: Optional[str] = None
) -> None:
    """
    Setup logger với cấu hình chuẩn
    
    ✅ FIX: Guard để tránh duplicate handlers khi được gọi nhiều lần
    
    Args:
        log_level: Mức độ log (DEBUG, INFO, WARNING, ERROR)
        log_file: Đường dẫn file log (optional)
    """
    # ✅ FIX: Guard - nếu đã có handlers (trừ default), không setup lại
    # Chỉ remove default handler nếu chưa có custom handlers
    if len(logger._core.handlers) > 1:  # Có custom handlers (không chỉ default)
        return  # Đã setup rồi, không setup lại
    
    # Remove default handler
    logger.remove()
    
    # Console handler với format đẹp
    # Sử dụng {extra[component]} và {extra[stage]} thay vì {name} để hiển thị logical names
    # Chỉ hiển thị component/stage nếu có giá trị (không empty)
    def console_formatter(record: Dict[str, Any]) -> str:
        time_str = record["time"].strftime("%Y-%m-%d %H:%M:%S")
        level = record["level"].name
        component = record["extra"].get("component") or ""
        stage = record["extra"].get("stage") or ""
        name = record["name"]
        function = record["function"]
        line = record["line"]
        message = record["message"]
        
        # Build parts
        parts = [
            f"<green>{time_str}</green>",
            f"<level>{level: <8}</level>"
        ]
        
        if component:
            parts.append(f"<cyan>{component}</cyan>")
        if stage:
            parts.append(f"<yellow>{stage}</yellow>")
        
        parts.append(f"<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan>")
        parts.append(f"<level>{message}</level>")
        
        return " | ".join(parts)
    
    logger.add(
        sys.stderr,
        format=console_formatter,
        level=log_level,
        colorize=True
    )
    
    # File handler nếu có
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # File format không có color, chỉ hiển thị component/stage nếu có
        def file_formatter(record: Dict[str, Any]) -> str:
            time_str = record["time"].strftime("%Y-%m-%d %H:%M:%S")
            level = record["level"].name
            component = record["extra"].get("component") or ""
            stage = record["extra"].get("stage") or ""
            name = record["name"]
            function = record["function"]
            line = record["line"]
            message = record["message"]
            
            # Build parts
            parts = [
                time_str,
                f"{level: <8}"
            ]
            
            if component:
                parts.append(component)
            if stage:
                parts.append(stage)
            
            parts.append(f"{name}:{function}:{line}")
            parts.append(message)
            
            return " | ".join(parts)
        
        logger.add(
            log_file,
            format=file_formatter,
            level=log_level,
            rotation="100 MB",
            retention="10 days",
            compression="zip",
            enqueue=True
        )


def get_logger(
    component: Optional[str] = None,
    stage: Optional[str] = None
) -> logger:
    """
    Get logger instance với component và stage
    
    Args:
        component: Tên component (ví dụ: "abuseipdb", "normalizer", "enricher")
        stage: Tên stage trong pipeline (ví dụ: "collect", "normalize", "enrich", "dedup")
    
    Returns:
        Logger instance đã được bind với component và stage
    
    Examples:
        # Collector
        log = get_logger(component="abuseipdb", stage="collect")
        log.info("Collecting IPs...")
        
        # Processor với stage
        log = get_logger(component="normalizer", stage="normalize")
        log.info("Normalizing IOC...")
        
        # Không có component/stage (dùng module name)
        log = get_logger()
        log.info("General log...")
    """
    extra = {}
    if component:
        extra["component"] = component
    if stage:
        extra["stage"] = stage
    
    if extra:
        return logger.bind(**extra)
    return logger


# Pipeline stages constants
class PipelineStage:
    """Constants cho các pipeline stages"""
    COLLECT = "collect"
    NORMALIZE = "normalize"
    VALIDATE = "validate"
    DEDUP = "dedup"
    WHITELIST = "whitelist"
    ENRICH = "enrich"
    LABEL = "label"
    STORAGE = "storage"

