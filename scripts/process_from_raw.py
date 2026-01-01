"""
Script to process IOCs from collected raw files
Only runs: enrichment, storage, and integration (no collection)
"""
import asyncio
import json
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.models.ioc import IOC, IOCType, ThreatType
from src.orchestrator.engine import IoCCollectionEngine
from src.utils.logger import setup_logger, get_logger
from configs.settings import LOG_LEVEL, LOG_FILE, RAW_DATA_DIR


def load_iocs_from_raw_file(raw_file: Path) -> List[IOC]:
    """
    Load IOCs from raw file
    
    Args:
        raw_file: Path to raw JSON file
        
    Returns:
        List of IOC objects
    """
    logger = get_logger(component="load_raw")
    
    if not raw_file.exists():
        raise FileNotFoundError(f"Raw file does not exist: {raw_file}")
    
    logger.info(f"Loading IOCs from file: {raw_file}")
    
    with open(raw_file, 'r', encoding='utf-8') as f:
        raw_data = json.load(f)
    
    iocs = []
    
    # Raw file format: [{"source": "...", "iocs": [...]}, ...]
    for collection_result in raw_data:
        source = collection_result.get("source", "unknown")
        source_iocs = collection_result.get("iocs", [])
        
        logger.info(f"Source {source}: {len(source_iocs)} IoC")
        
        for ioc_dict in source_iocs:
            try:
                # Parse IOC from dict
                ioc = IOC(
                    value=ioc_dict["value"],
                    type=IOCType(ioc_dict["type"]),
                    threat_type=ThreatType(ioc_dict.get("threat_type", "unknown")),
                    source=ioc_dict.get("source", source),
                    sources=ioc_dict.get("sources", []),
                    source_id=ioc_dict.get("source_id"),
                    confidence=ioc_dict.get("confidence", -1.0),
                    description=ioc_dict.get("description"),
                    tags=ioc_dict.get("tags", []),
                    references=ioc_dict.get("references", []),
                    source_metadata=ioc_dict.get("source_metadata", {}),
                    enrichment_data=ioc_dict.get("enrichment_data", {}),
                    first_seen=ioc_dict.get("first_seen"),
                    last_seen=ioc_dict.get("last_seen"),
                )
                iocs.append(ioc)
            except Exception as e:
                logger.warning(f"Cannot parse IOC from dict: {ioc_dict.get('value', 'unknown')}: {e}")
                continue
    
    logger.info(f"Loaded {len(iocs)} IOCs from raw file")
    return iocs


async def main():
    """Main function"""
    # Setup logger
    log_dir = Path(LOG_FILE).parent
    log_dir.mkdir(parents=True, exist_ok=True)
    setup_logger(log_level=LOG_LEVEL, log_file=LOG_FILE)
    logger = get_logger(component="process_from_raw")
    
    # Find latest raw file
    raw_dir = Path(RAW_DATA_DIR)
    raw_files = sorted(raw_dir.glob("collection_raw_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    
    if not raw_files:
        logger.error(f"No raw files found in {raw_dir}")
        return 1
    
    raw_file = raw_files[0]
    logger.info(f"Using latest raw file: {raw_file}")
    
    try:
        # Load IOCs from raw file
        raw_iocs = load_iocs_from_raw_file(raw_file)
        
        if not raw_iocs:
            logger.warning("No IOCs in raw file")
            return 0
        
        # Initialize engine (no collectors needed)
        engine = IoCCollectionEngine()
        
        start_time = datetime.now()
        logger.info(f"Starting processing {len(raw_iocs)} IOCs from raw file")
        
        # Process (normalize, validate, deduplicate, whitelist filter, enrich)
        processed_iocs = await engine.process(raw_iocs)
        
        if not processed_iocs:
            logger.warning("No valid IOCs after processing")
            return 0
        
        logger.info(f"After processing: {len(processed_iocs)} IOCs")
        
        # Save to DB
        if engine.postgres_storage:
            db_count = engine.save_to_database(processed_iocs)
            logger.info(f"Saved {db_count} IOCs to database")
        
        # Export to MISP
        if engine.misp_storage:
            misp_count = await engine.export_to_misp(processed_iocs)
            logger.info(f"Exported {misp_count} IOCs to MISP")
        
        # Save results
        end_time = datetime.now()
        engine.save_results(processed_iocs, start_time, end_time)
        
        duration = (end_time - start_time).total_seconds()
        logger.info(f"Completed: {len(processed_iocs)} IOCs processed in {duration:.2f}s")
        
        return 0
        
    except Exception as e:
        logger.exception(f"Error during processing: {e}")
        return 1
    finally:
        # Shutdown engine
        try:
            await engine.shutdown()
        except Exception as e:
            logger.error(f"Error during engine shutdown: {e}")


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)


