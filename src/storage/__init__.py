"""
Storage module - Lưu trữ IoC
"""
from src.storage.postgres import PostgreSQLStorage
from src.storage.misp import MISPStorage

__all__ = [
    "PostgreSQLStorage",
    "MISPStorage"
]

