"""
PostgreSQL Storage - Lưu trữ IoC vào database
"""
from typing import List, Optional, Set
from datetime import datetime
from pathlib import Path
from sqlalchemy import create_engine, Column, String, Float, DateTime, Text, JSON, Enum, Boolean, UniqueConstraint
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
import uuid
from loguru import logger

from src.models.ioc import IOC, IOCType, ThreatType
from configs.settings import DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD


Base = declarative_base()


class IOCModel(Base):
    """SQLAlchemy model cho IOC"""
    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint('value', 'type', name='iocs_value_type_unique'),
    )
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    value = Column(String, nullable=False, index=True)
    type = Column(String, nullable=False, index=True)
    threat_type = Column(String, nullable=False)
    source = Column(String, nullable=False, index=True)
    sources = Column(JSONB, nullable=False, server_default='[]')  # Danh sách tất cả nguồn (cross-verification)
    source_id = Column(String, nullable=True)
    confidence = Column(Float, default=0.0)
    description = Column(Text, nullable=True)
    tags = Column(JSONB, nullable=False, server_default='[]')
    references = Column("references", JSONB, nullable=False, server_default='[]')  # Escape reserved keyword
    source_metadata = Column(JSONB, nullable=False, server_default='{}')
    enrichment_data = Column(JSONB, nullable=False, server_default='{}')
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True, index=True)
    to_ids = Column(Boolean, default=True, index=True)
    created_at = Column(DateTime, default=datetime.now, index=True)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)
    
    def to_ioc(self) -> IOC:
        """Convert model to IOC"""
        # Giữ lại tất cả enrichment_data từ database (đã được clean khi lưu)
        enrichment = self.enrichment_data or {}
        
        # Note: is_active và to_ids không có trong IOC model hiện tại,
        # nhưng có thể được sử dụng để filter khi query
        # Lấy sources từ database, fallback về [source] nếu chưa có (backward compatibility)
        # Đảm bảo sources luôn là list, không phải None
        sources = self.sources if (hasattr(self, 'sources') and self.sources) else ([self.source] if self.source else [])
        # Nếu sources là None hoặc không phải list, chuyển thành list
        if sources is None:
            sources = [self.source] if self.source else []
        elif not isinstance(sources, list):
            sources = [sources] if sources else []
        
        ioc = IOC(
            id=str(self.id),
            value=self.value,
            type=IOCType(self.type),
            threat_type=ThreatType(self.threat_type),
            source=self.source,
            sources=sources,  # Cross-verification: danh sách tất cả nguồn
            source_id=self.source_id,
            confidence=self.confidence,
            description=self.description,
            tags=self.tags or [],
            references=self.references or [],
            source_metadata=self.source_metadata or {},
            enrichment_data=enrichment,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            created_at=self.created_at,
            updated_at=self.updated_at
        )
        
        return ioc


class PostgreSQLStorage:
    """PostgreSQL storage handler"""
    
    def __init__(self):
        """Initialize PostgreSQL connection"""
        self.connection_string = (
            f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
        )
        self.engine = create_engine(self.connection_string, echo=False)
        self.SessionLocal = sessionmaker(bind=self.engine)
        self._create_tables()
    
    def _create_tables(self):
        """Tạo bảng nếu chưa tồn tại và chạy migrations"""
        try:
            Base.metadata.create_all(self.engine)
            logger.info("Database tables da duoc tao/kiem tra")
            
            # Chạy migration để thêm column sources nếu chưa có
            self._run_migrations()
        except Exception as e:
            logger.error(f"Loi khi tao tables: {e}")
    
    def _run_migrations(self):
        """Chạy database migrations"""
        try:
            from sqlalchemy import text
            migration_file = Path(__file__).parent / "migrations" / "add_sources_column.sql"
            if migration_file.exists():
                with open(migration_file, 'r', encoding='utf-8') as f:
                    migration_sql = f.read()
                with self.engine.connect() as conn:
                    conn.execute(text(migration_sql))
                    conn.commit()
                logger.info("Migration add_sources_column da duoc chay")
        except Exception as e:
            # Migration có thể fail nếu column đã tồn tại, không cần lo lắng
            logger.debug(f"Migration check (co the da chay truoc do): {e}")
    
    def save_ioc(self, ioc: IOC) -> bool:
        """
        Lưu một IOC vào database
        
        Args:
            ioc: IOC cần lưu
        
        Returns:
            True nếu thành công
        """
        # Kiểm tra nếu ioc là string thay vì IOC object
        if isinstance(ioc, str):
            logger.error(f"save_ioc nhan string thay vi IOC object: {ioc}")
            return False
        
        session = self.SessionLocal()
        try:
            # Helper để lấy giá trị enum hoặc string
            def get_enum_value(enum_or_str):
                return enum_or_str.value if hasattr(enum_or_str, 'value') else str(enum_or_str)
            
            type_value = get_enum_value(ioc.type)
            threat_type_value = get_enum_value(ioc.threat_type)
            
            # Tìm IOC đã tồn tại
            existing = session.query(IOCModel).filter_by(
                value=ioc.value,
                type=type_value
            ).first()
            
            if existing:
                # Làm sạch enrichment_data trước khi lưu
                ioc.clean_enrichment_data()
                
                # Merge sources: hợp nhất sources list (cross-verification)
                # Đảm bảo sources luôn là list, không phải None
                existing_sources = existing.sources if (hasattr(existing, 'sources') and existing.sources) else ([existing.source] if existing.source else [])
                new_sources = ioc.sources if (hasattr(ioc, 'sources') and ioc.sources) else ([ioc.source] if ioc.source else [])
                # Đảm bảo cả hai đều là list
                if not isinstance(existing_sources, list):
                    existing_sources = [existing_sources] if existing_sources else []
                if not isinstance(new_sources, list):
                    new_sources = [new_sources] if new_sources else []
                merged_sources = list(dict.fromkeys(existing_sources + new_sources))  # Loại bỏ duplicate, giữ thứ tự
                
                # Cập nhật - đảm bảo tất cả dữ liệu đều được cập nhật
                existing.threat_type = threat_type_value
                existing.confidence = ioc.confidence
                existing.description = ioc.description
                existing.tags = ioc.tags if ioc.tags else []
                existing.references = ioc.references if ioc.references else []
                existing.source_metadata = ioc.source_metadata if ioc.source_metadata else {}
                existing.sources = merged_sources  # Cập nhật sources list (merge)
                # enrichment_data đã được clean trong clean_enrichment_data()
                existing.enrichment_data = ioc.enrichment_data if ioc.enrichment_data else {}
                existing.last_seen = datetime.now()
                existing.updated_at = datetime.now()
                
                logger.debug(f"Cap nhat IOC {ioc.value}: tags={len(existing.tags or [])}, references={len(existing.references or [])}, "
                           f"source_metadata keys={list(existing.source_metadata.keys()) if existing.source_metadata else []}, "
                           f"enrichment_data keys={list(existing.enrichment_data.keys()) if existing.enrichment_data else []}")
            else:
                # Làm sạch enrichment_data trước khi lưu
                ioc.clean_enrichment_data()
                
                # Tạo mới - đảm bảo tất cả dữ liệu đều được lưu
                now = datetime.now()
                # Lấy sources từ IOC, fallback về [source] nếu chưa có
                # Đảm bảo sources luôn là list, không phải None
                sources = ioc.sources if (hasattr(ioc, 'sources') and ioc.sources) else ([ioc.source] if ioc.source else [])
                if not isinstance(sources, list):
                    sources = [sources] if sources else []
                
                db_ioc = IOCModel(
                    id=uuid.uuid4() if not ioc.id else uuid.UUID(ioc.id),
                    value=ioc.value,
                    type=type_value,
                    threat_type=threat_type_value,
                    source=ioc.source,
                    sources=sources,  # Lưu sources list (cross-verification)
                    source_id=ioc.source_id,
                    confidence=ioc.confidence,
                    description=ioc.description,
                    tags=ioc.tags if ioc.tags else [],
                    references=ioc.references if ioc.references else [],
                    source_metadata=ioc.source_metadata if ioc.source_metadata else {},
                    enrichment_data=ioc.enrichment_data if ioc.enrichment_data else {},
                    first_seen=ioc.first_seen or now,
                    last_seen=ioc.last_seen or now,
                    is_active=True,
                    to_ids=True
                )
                session.add(db_ioc)
                
                logger.debug(f"Tao moi IOC {ioc.value}: tags={len(db_ioc.tags or [])}, references={len(db_ioc.references or [])}, "
                           f"source_metadata keys={list(db_ioc.source_metadata.keys()) if db_ioc.source_metadata else []}, "
                           f"enrichment_data keys={list(db_ioc.enrichment_data.keys()) if db_ioc.enrichment_data else []}")
            
            session.commit()
            return True
        except Exception as e:
            session.rollback()
            logger.error(f"Loi khi luu IOC {ioc.value}: {e}")
            return False
        finally:
            session.close()
    
    def save_batch(self, iocs: List[IOC]) -> int:
        """
        Lưu nhiều IOC vào database (batch mode - tối ưu hóa với atomic upsert)
        Sử dụng ON CONFLICT để tránh N+1 query problem
        
        Args:
            iocs: List các IOC
        
        Returns:
            Số lượng IOC đã lưu thành công
        """
        if not iocs:
            return 0
        
        session = self.SessionLocal()
        try:
            # Helper để lấy giá trị enum
            def get_enum_value(enum_or_str):
                return enum_or_str.value if hasattr(enum_or_str, 'value') else str(enum_or_str)
            
            now = datetime.now()
            upsert_data = []
            
            # Build data cho bulk upsert
            for ioc in iocs:
                try:
                    # Kiểm tra ioc là IOC object, không phải dict
                    if not isinstance(ioc, IOC):
                        logger.error(f"save_batch: Bo qua item khong phai IOC object: {type(ioc)} - {ioc}")
                        continue
                    
                    # Clean enrichment_data trước khi lưu
                    ioc.clean_enrichment_data()
                    
                    type_value = get_enum_value(ioc.type)
                    threat_type_value = get_enum_value(ioc.threat_type)
                    
                    # Lấy sources từ IOC, fallback về [source] nếu chưa có
                    # Đảm bảo sources luôn là list, không phải None
                    sources = ioc.sources if (hasattr(ioc, 'sources') and ioc.sources) else ([ioc.source] if ioc.source else [])
                    if not isinstance(sources, list):
                        sources = [sources] if sources else []
                    
                    upsert_data.append({
                        'value': ioc.value,
                        'type': type_value,
                        'threat_type': threat_type_value,
                        'source': ioc.source,
                        'sources': sources,  # Lưu sources list (cross-verification)
                        'source_id': ioc.source_id,
                        'confidence': ioc.confidence or 0.0,
                        'description': ioc.description,
                        'tags': ioc.tags if ioc.tags else [],
                        'references': ioc.references if ioc.references else [],
                        'source_metadata': ioc.source_metadata if ioc.source_metadata else {},
                        'enrichment_data': ioc.enrichment_data if ioc.enrichment_data else {},
                        'first_seen': ioc.first_seen or now,
                        'last_seen': now,
                        'is_active': True,  # Mặc định active khi được cập nhật
                        'to_ids': True,
                        'updated_at': now
                    })
                except Exception as e:
                    logger.error(f"Loi khi xu ly IOC {getattr(ioc, 'value', 'UNKNOWN')}: {e}", exc_info=True)
                    continue
            
            # Kiểm tra dữ liệu trước khi upsert
            if not upsert_data:
                logger.warning("Khong co IOC nao de luu sau khi xu ly")
                return 0
            
            # Validate dữ liệu - đảm bảo tất cả các field cần thiết đều có
            for idx, data in enumerate(upsert_data):
                required_fields = ['value', 'type', 'threat_type', 'source']
                missing_fields = [f for f in required_fields if f not in data]
                if missing_fields:
                    logger.error(f"IOC {idx} thieu cac field: {missing_fields}. Data: {data}")
                    # Xóa IOC không hợp lệ
                    upsert_data = [d for d in upsert_data if all(f in d for f in required_fields)]
                    break
            
            # Sử dụng PostgreSQL INSERT ... ON CONFLICT (upsert)
            try:
                stmt = pg_insert(IOCModel).values(upsert_data)
                
                # ON CONFLICT: update các fields, nhưng giữ first_seen nếu đã tồn tại
                # Merge sources: hợp nhất sources list (cross-verification)
                # Sources là JSONB array, cần merge bằng JSONB functions
                from sqlalchemy import func, text
                stmt = stmt.on_conflict_do_update(
                    constraint='iocs_value_type_unique',
                    set_={
                        'threat_type': stmt.excluded.threat_type,
                        'confidence': stmt.excluded.confidence,
                        'description': stmt.excluded.description,
                        'tags': stmt.excluded.tags,
                        'references': stmt.excluded.references,
                        'source_metadata': stmt.excluded.source_metadata,
                        # Merge sources: hợp nhất JSONB arrays và loại bỏ duplicate
                        # Sử dụng jsonb_array_elements_text để unnest, sau đó jsonb_agg để aggregate
                        'sources': text("""
                            (
                                SELECT jsonb_agg(DISTINCT value ORDER BY value)
                                FROM (
                                    SELECT jsonb_array_elements_text(COALESCE(iocs.sources, '[]'::jsonb)) AS value
                                    UNION
                                    SELECT jsonb_array_elements_text(COALESCE(EXCLUDED.sources, '[]'::jsonb)) AS value
                                ) AS merged
                            )
                        """),
                        'enrichment_data': stmt.excluded.enrichment_data,
                        'last_seen': stmt.excluded.last_seen,
                        'is_active': stmt.excluded.is_active,
                        'to_ids': stmt.excluded.to_ids,
                        'updated_at': stmt.excluded.updated_at,
                        # Giữ first_seen cũ nếu đã tồn tại - không update khi conflict
                    }
                )
                
                # Note: first_seen sẽ không được update khi conflict (giữ nguyên giá trị cũ)
                # Nếu muốn giữ first_seen cũ, ta không set nó trong ON CONFLICT
                
                # Execute bulk upsert
                result = session.execute(stmt)
                session.commit()
                logger.debug(f"Upsert thanh cong: {result.rowcount if hasattr(result, 'rowcount') else 'N/A'} rows")
            except KeyError as ke:
                logger.error(f"KeyError khi thuc hien upsert: {ke}. So luong IOC: {len(upsert_data)}")
                # Log một vài IOC đầu tiên để debug
                if upsert_data:
                    logger.error(f"Vi du IOC dau tien (keys: {list(upsert_data[0].keys())}): {upsert_data[0]}")
                # Fallback to individual saves
                logger.info("Fallback: luu tung IOC mot do KeyError")
                return self._save_batch_fallback(iocs)
            except Exception as e:
                logger.error(f"Loi khac khi thuc hien upsert: {e}", exc_info=True)
                # Fallback to individual saves
                logger.info("Fallback: luu tung IOC mot do loi khac")
                return self._save_batch_fallback(iocs)
            
            saved_count = len(upsert_data)
            logger.info(f"Da batch upsert {saved_count} IOC vao database")
            return saved_count
            
        except Exception as e:
            session.rollback()
            logger.error(f"Loi khi batch save IOCs: {e}", exc_info=True)
            # Fallback: lưu từng cái một nếu batch mode thất bại
            logger.info("Fallback: luu tung IOC mot")
            return self._save_batch_fallback(iocs)
        finally:
            session.close()
    
    def _save_batch_fallback(self, iocs: List[IOC]) -> int:
        """
        Fallback method: lưu từng IOC một (nếu batch mode thất bại)
        
        Args:
            iocs: List các IOC
        
        Returns:
            Số lượng IOC đã lưu thành công
        """
        saved = 0
        for ioc in iocs:
            if self.save_ioc(ioc):
                saved += 1
        return saved
    
    def get_iocs_by_period(self, start: datetime, end: datetime) -> List[IOC]:
        """
        Lấy IoC trong khoảng thời gian
        
        Args:
            start: Thời gian bắt đầu
            end: Thời gian kết thúc
        
        Returns:
            List các IOC
        """
        session = self.SessionLocal()
        try:
            db_iocs = session.query(IOCModel).filter(
                IOCModel.created_at >= start,
                IOCModel.created_at <= end
            ).all()
            return [ioc.to_ioc() for ioc in db_iocs]
        except Exception as e:
            logger.error(f"Loi khi lay IoC tu database: {e}")
            return []
        finally:
            session.close()
    
    def get_existing_ioc_keys(self, source: Optional[str] = None, since: Optional[datetime] = None) -> Set[str]:
        """
        Lấy set các key (type:value) của IoC đã tồn tại trong database
        
        Args:
            source: Lọc theo source (nếu None thì lấy tất cả)
            since: Chỉ lấy IoC sau thời điểm này (nếu None thì lấy tất cả)
        
        Returns:
            Set các key dạng "type:value"
        """
        session = self.SessionLocal()
        try:
            query = session.query(IOCModel.type, IOCModel.value)
            
            if source:
                query = query.filter(IOCModel.source == source)
            
            if since:
                query = query.filter(IOCModel.created_at >= since)
            
            results = query.all()
            return {f"{row.type}:{row.value.lower()}" for row in results}
        except Exception as e:
            logger.error(f"Loi khi lay existing IoC keys: {e}")
            return set()
        finally:
            session.close()
    
    def filter_existing_iocs(self, iocs: List[IOC]) -> List[IOC]:
        """
        Lọc bỏ các IoC đã tồn tại trong database
        
        Args:
            iocs: List các IOC cần kiểm tra
        
        Returns:
            List các IOC chưa tồn tại trong database
        """
        if not iocs:
            return []
        
        # Lấy set các key đã tồn tại
        existing_keys = self.get_existing_ioc_keys()
        
        # Helper để tạo key
        def get_key(ioc: IOC) -> str:
            type_value = ioc.type.value if hasattr(ioc.type, 'value') else str(ioc.type)
            return f"{type_value}:{ioc.value.lower()}"
        
        # Lọc IoC chưa tồn tại - đảm bảo chỉ trả về IOC objects
        new_iocs = []
        for ioc in iocs:
            if not isinstance(ioc, IOC):
                logger.warning(f"filter_existing_iocs: Bo qua item khong phai IOC object: {type(ioc)} - {ioc}")
                continue
            if get_key(ioc) not in existing_keys:
                new_iocs.append(ioc)
        
        if len(new_iocs) < len(iocs):
            logger.info(f"Da loc bo {len(iocs) - len(new_iocs)} IoC da ton tai trong database")
        
        return new_iocs
    
    def search_by_tag(self, tag: str, is_active: Optional[bool] = True) -> List[IOC]:
        """
        Tìm tất cả IOC có chứa tag cụ thể (sử dụng JSONB @> operator)
        
        Args:
            tag: Tag cần tìm (ví dụ: "cobaltstrike", "apt28")
            is_active: Chỉ lấy IOC active (None = lấy tất cả)
        
        Returns:
            List các IOC có chứa tag
        """
        session = self.SessionLocal()
        try:
            from sqlalchemy import func
            # Sử dụng JSONB @> operator để tìm tag trong array
            query = session.query(IOCModel).filter(
                IOCModel.tags.contains([tag])
            )
            
            if is_active is not None:
                query = query.filter(IOCModel.is_active == is_active)
            
            db_iocs = query.all()
            logger.debug(f"Tim thay {len(db_iocs)} IOC co tag '{tag}'")
            return [ioc.to_ioc() for ioc in db_iocs]
        except Exception as e:
            logger.error(f"Loi khi tim IOC theo tag {tag}: {e}")
            return []
        finally:
            session.close()
    
    def deactivate_old_iocs(self, days: int = 30) -> int:
        """
        Deactivate các IOC quá cũ (không được cập nhật trong N ngày)
        Hữu ích để tối ưu hóa danh sách chặn (firewall/EDR rules)
        
        Args:
            days: Số ngày không được cập nhật để coi là "cũ"
        
        Returns:
            Số lượng IOC đã được deactivate
        """
        session = self.SessionLocal()
        try:
            from datetime import timedelta
            cutoff_date = datetime.now() - timedelta(days=days)
            
            # Deactivate các IOC chưa được cập nhật trong N ngày
            result = session.query(IOCModel).filter(
                IOCModel.is_active == True,
                IOCModel.last_seen < cutoff_date
            ).update({
                'is_active': False,
                'updated_at': datetime.now()
            }, synchronize_session=False)
            
            session.commit()
            logger.info(f"Da deactivate {result} IOC cu (khong cap nhat trong {days} ngay)")
            return result
        except Exception as e:
            session.rollback()
            logger.error(f"Loi khi deactivate old IOCs: {e}")
            return 0
        finally:
            session.close()
    
    def get_active_iocs(self, source: Optional[str] = None) -> List[IOC]:
        """
        Lấy tất cả IOC active (có thể filter theo source)
        
        Args:
            source: Lọc theo source (None = tất cả)
        
        Returns:
            List các IOC active
        """
        session = self.SessionLocal()
        try:
            query = session.query(IOCModel).filter(IOCModel.is_active == True)
            
            if source:
                query = query.filter(IOCModel.source == source)
            
            db_iocs = query.all()
            return [ioc.to_ioc() for ioc in db_iocs]
        except Exception as e:
            logger.error(f"Loi khi lay active IOCs: {e}")
            return []
        finally:
            session.close()

