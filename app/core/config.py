from pydantic import BaseModel


class Settings(BaseModel):
    app_name: str = "ShaifSec Security Headers Analyzer"
    request_timeout_seconds: float = 10.0
    max_redirects: int = 5
    max_response_bytes: int = 262_144
    history_db_path: str = "data/scan_history.db"
    enable_scan_history: bool = True
    scan_lock_limit: int = 2


settings = Settings()
