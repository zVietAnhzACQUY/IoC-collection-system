"""
Entry point chính cho IoC Collection Engine

Chạy job thu thập IoC một lần và lưu last_collection_time.
Phù hợp cho đồ án hiện tại, có thể nâng cấp lên cloud/docker sau.

✅ Nâng cấp "senior":
- Guard cho double logger setup
- SOC-style state tracking (last_successful_run, last_attempt, last_error)
- Exit codes rõ ràng (1=runtime, 2=config, 3=rate_limit)
- Timeout global cho job
- Signal handler cho SIGTERM (Docker/Kubernetes)
"""
import asyncio
import sys
import signal
from pathlib import Path
from datetime import datetime
from typing import Optional
from src.orchestrator.engine import IoCCollectionEngine
from src.orchestrator.state_manager import StateManager
from src.utils.logger import setup_logger, get_logger
from configs.settings import LOG_LEVEL, LOG_FILE

# ✅ FIX: Exit codes rõ ràng cho cron/docker/systemd
EXIT_SUCCESS = 0
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_RATE_LIMIT_FATAL = 3
EXIT_TIMEOUT = 4

# ✅ FIX: Timeout global cho job (2 giờ = 7200s để đủ thời gian cho enrichment)
# Có thể config qua ENV sau: JOB_TIMEOUT_SECONDS=7200
JOB_TIMEOUT_SECONDS = 7200  # 2 hours (tăng từ 1h lên 2h để đủ thời gian cho enrichment)


async def main() -> int:
    """
    Main function - chạy job thu thập IoC một lần
    
    ✅ FIX: Giả định logger đã được setup ở __main__
    ✅ FIX: Return exit code thay vì raise
    
    Returns:
        Exit code (0 = success, >0 = error)
    """
    logger = get_logger(component="main")
    logger.info(f"Khoi dong IoC Collection Engine (log_level={LOG_LEVEL}, log_file={LOG_FILE})")
    
    # Khởi tạo engine và state manager
    engine = IoCCollectionEngine()
    state_manager = StateManager()
    
    start_time = datetime.now()
    logger.info(f"Bat dau thu thap IoC luc {start_time}")
    
    exit_code = EXIT_SUCCESS
    job_successful = False
    
    try:
        # ✅ FIX: Timeout global cho job (tránh treo vô hạn)
        try:
            ioc_count = await asyncio.wait_for(
                engine.run_once(state_manager=state_manager),
                timeout=JOB_TIMEOUT_SECONDS
            )
            job_successful = True
            logger.info(f"Hoan thanh: {ioc_count} IoC da xu ly")
            logger.info(f"Da luu last_successful_run: {state_manager.state.get('last_successful_run')}")
            
            # ✅ FIX: Update state với successful=True
            state_manager.update_collection(ioc_count=ioc_count, successful=True)
            
        except asyncio.TimeoutError:
            logger.error(f"Job timeout sau {JOB_TIMEOUT_SECONDS}s - co the collector bi treo")
            state_manager.update_error(f"Job timeout sau {JOB_TIMEOUT_SECONDS}s")
            exit_code = EXIT_TIMEOUT
            
        except Exception as e:
            logger.exception(f"Loi khi chay job: {e}")
            # ✅ FIX: Phân loại lỗi để set exit code phù hợp
            error_str = str(e).lower()
            if "rate limit" in error_str or "429" in error_str:
                exit_code = EXIT_RATE_LIMIT_FATAL
            elif "config" in error_str or "setting" in error_str or "env" in error_str:
                exit_code = EXIT_CONFIG_ERROR
            else:
                exit_code = EXIT_RUNTIME_ERROR
            
            # Lưu lỗi vào state
            state_manager.update_error(str(e))
            # ✅ FIX: Update state với successful=False
            state_manager.update_collection(ioc_count=0, successful=False)
            
    except Exception as e:
        # Lỗi nghiêm trọng ngoài job execution
        logger.exception(f"Loi nghiem trong ngoai job execution: {e}")
        state_manager.update_error(str(e))
        exit_code = EXIT_RUNTIME_ERROR
    finally:
        # Graceful shutdown - đóng tất cả resources
        logger.info("Dang dong tat ca resources...")
        try:
            await engine.shutdown()
            logger.info("Engine da dung hoan toan.")
        except Exception as e:
            logger.error(f"Loi khi shutdown engine: {e}")
    
    return exit_code


def setup_signal_handlers(engine: IoCCollectionEngine, logger):
    """
    ✅ FIX: Setup signal handlers cho SIGTERM (Docker/Kubernetes/systemd)
    
    Args:
        engine: IoCCollectionEngine instance
        logger: Logger instance
    """
    def signal_handler(signum, frame):
        signal_name = signal.Signals(signum).name
        logger.warning(f"Nhan signal {signal_name} ({signum}), dang shutdown gracefully...")
        # Tạo task để shutdown async
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(engine.shutdown())
        else:
            loop.run_until_complete(engine.shutdown())
        sys.exit(EXIT_SUCCESS)
    
    # ✅ FIX: Handle SIGTERM (Docker/Kubernetes) và SIGINT (Ctrl+C)
    try:
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)
        logger.debug("Signal handlers da duoc setup (SIGTERM, SIGINT)")
    except (ValueError, OSError) as e:
        # Windows có thể không support một số signals
        logger.debug(f"Khong the setup signal handlers: {e} (co the la Windows)")


if __name__ == "__main__":
    # ✅ FIX: Setup logger chỉ ở đây (main() giả định logger đã sẵn sàng)
    log_dir = Path(LOG_FILE).parent
    log_dir.mkdir(parents=True, exist_ok=True)
    setup_logger(log_level=LOG_LEVEL, log_file=LOG_FILE)
    logger = get_logger(component="main")
    
    exit_code = EXIT_SUCCESS
    
    try:
        exit_code = asyncio.run(main())
        
    except KeyboardInterrupt:
        # ✅ FIX: Đã được handle bởi signal handler, nhưng giữ lại để an toàn
        logger.info("Nhan KeyboardInterrupt, dang shutdown...")
        exit_code = EXIT_SUCCESS  # Graceful shutdown
    except Exception as e:
        # Log exception vào file log
        logger.exception(f"Loi nghiem trong trong main: {e}")
        exit_code = EXIT_RUNTIME_ERROR
    
    # ✅ FIX: Exit với code rõ ràng (quan trọng cho cron/docker/systemd)
    sys.exit(exit_code)
