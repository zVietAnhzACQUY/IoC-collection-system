"""
State Manager - Quản lý trạng thái của hệ thống
"""
from typing import Dict, Any, Optional
from datetime import datetime
from pathlib import Path
import json
from loguru import logger

from configs.settings import RESULTS_DIR


class StateManager:
    """Quản lý trạng thái và metadata của hệ thống"""
    
    def __init__(self, state_file: str = "results/state.json"):
        """
        Initialize state manager
        
        Args:
            state_file: Đường dẫn file lưu state
        """
        self.state_file = Path(state_file)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state = self._load_state()
    
    def _load_state(self) -> Dict[str, Any]:
        """Load state từ file"""
        default_state = {
            "last_collection": None,  # Deprecated - dùng last_successful_run
                "last_collection_per_source": {},  # Track per source
                "total_collections": 0,
                "total_iocs_collected": 0,
            "last_error": None,  # Deprecated - dùng last_error dict
            # ✅ FIX: SOC-style state tracking
            "last_successful_run": None,  # Chỉ update khi job thành công hoàn toàn
            "last_attempt": None,  # Update mỗi lần chạy (thành công hoặc thất bại)
            "last_error": None  # Dict với message và timestamp
        }
        
        if not self.state_file.exists():
            return default_state
        
        try:
            with open(self.state_file, 'r', encoding='utf-8') as f:
                state = json.load(f)
                # Ensure backward compatibility
                if "last_collection_per_source" not in state:
                    state["last_collection_per_source"] = {}
                # ✅ FIX: Migrate old state format
                if "last_successful_run" not in state:
                    # Migrate từ last_collection nếu có
                    if state.get("last_collection"):
                        state["last_successful_run"] = state["last_collection"]
                    else:
                        state["last_successful_run"] = None
                if "last_attempt" not in state:
                    state["last_attempt"] = None
                # Migrate old last_error format (string -> dict)
                if "last_error" in state and isinstance(state["last_error"], str):
                    state["last_error"] = {
                        "message": state["last_error"],
                        "timestamp": datetime.now().isoformat()
                    }
                return state
        except Exception as e:
            logger.error(f"Loi khi load state: {e}")
            return default_state
    
    def save_state(self):
        """Lưu state vào file"""
        try:
            with open(self.state_file, 'w', encoding='utf-8') as f:
                json.dump(self.state, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Loi khi luu state: {e}")
    
    def update_collection(self, ioc_count: int, source: Optional[str] = None, successful: bool = True):
        """
        Cập nhật state sau khi thu thập
        
        Args:
            ioc_count: Số lượng IoC thu thập được
            source: Tên source (nếu None thì cập nhật tổng thể)
            successful: True nếu job thành công, False nếu thất bại
        """
        now = datetime.now().isoformat()
        self.state["last_collection"] = now
        self.state["total_collections"] = self.state.get("total_collections", 0) + 1
        self.state["total_iocs_collected"] = self.state.get("total_iocs_collected", 0) + ioc_count
        
        # ✅ FIX: Update SOC-style state tracking
        self.state["last_attempt"] = now
        if successful:
            self.state["last_successful_run"] = now
        
        # Update per-source timestamp
        if source:
            if "last_collection_per_source" not in self.state:
                self.state["last_collection_per_source"] = {}
            self.state["last_collection_per_source"][source] = now
        
        self.save_state()
    
    def get_last_collection_time(self, source: Optional[str] = None) -> Optional[datetime]:
        """
        Lấy thời gian thu thập cuối cùng
        
        Args:
            source: Tên source (nếu None thì trả về tổng thể)
        
        Returns:
            datetime hoặc None
        """
        if source:
            per_source = self.state.get("last_collection_per_source", {})
            timestamp_str = per_source.get(source)
        else:
            timestamp_str = self.state.get("last_collection")
        
        if timestamp_str:
            try:
                return datetime.fromisoformat(timestamp_str)
            except (ValueError, TypeError):
                return None
        return None
    
    def update_error(self, error: str):
        """
        Cập nhật lỗi cuối cùng
        
        ✅ FIX: Luôn update last_attempt khi có lỗi
        
        Args:
            error: Thông báo lỗi
        """
        now = datetime.now().isoformat()
        self.state["last_error"] = {
            "message": str(error),
            "timestamp": now
        }
        # ✅ FIX: Update last_attempt khi có lỗi (để track rằng job đã chạy nhưng fail)
        if "last_attempt" not in self.state or not self.state["last_attempt"]:
            self.state["last_attempt"] = now
        self.save_state()
    
    def get_state(self) -> Dict[str, Any]:
        """Lấy state hiện tại"""
        return self.state.copy()

