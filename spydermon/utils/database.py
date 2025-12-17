"""
Database Backend - SQLite database for analysis history
Stores analysis results, statistics, and user preferences
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from loguru import logger


@dataclass
class AnalysisRecord:
    """Record of a file analysis."""
    id: int
    file_path: str
    file_name: str
    file_hash: str
    file_size: int
    analysis_date: str
    risk_score: int
    analysis_data: Dict[str, Any]
    tags: List[str]


class AnalysisDatabase:
    """
    SQLite database for storing analysis history.
    
    Usage:
        db = AnalysisDatabase()
        db.save_analysis(file_path, hash, data)
        history = db.get_history(limit=10)
    """
    
    DB_PATH = os.path.join(os.path.expanduser("~"), ".cage", "analysis.db")
    
    def __init__(self, db_path: str = None):
        self.db_path = db_path or self.DB_PATH
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()
    
    def _init_db(self):
        """Initialize database schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    file_size INTEGER,
                    analysis_date TEXT NOT NULL,
                    risk_score INTEGER DEFAULT 0,
                    analysis_data TEXT,
                    tags TEXT,
                    UNIQUE(file_hash)
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stat_name TEXT UNIQUE NOT NULL,
                    stat_value TEXT,
                    updated_at TEXT
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS recent_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT UNIQUE NOT NULL,
                    file_name TEXT NOT NULL,
                    accessed_at TEXT NOT NULL
                )
            """)
            
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_file_hash ON analyses(file_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_analysis_date ON analyses(analysis_date)
            """)
            
            conn.commit()
    
    def save_analysis(
        self,
        file_path: str,
        file_hash: str,
        analysis_data: Dict[str, Any],
        risk_score: int = 0,
        tags: List[str] = None
    ) -> int:
        """
        Save or update analysis record.
        
        Args:
            file_path: Path to analyzed file
            file_hash: SHA256 hash of file
            analysis_data: Analysis results
            risk_score: Risk score (0-100)
            tags: List of tags
        
        Returns:
            Record ID
        """
        file_name = os.path.basename(file_path)
        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        now = datetime.now().isoformat()
        data_json = json.dumps(analysis_data, default=str)
        tags_json = json.dumps(tags or [])
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                INSERT INTO analyses (file_path, file_name, file_hash, file_size,
                                     analysis_date, risk_score, analysis_data, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_hash) DO UPDATE SET
                    file_path = excluded.file_path,
                    analysis_date = excluded.analysis_date,
                    risk_score = excluded.risk_score,
                    analysis_data = excluded.analysis_data,
                    tags = excluded.tags
            """, (file_path, file_name, file_hash, file_size, now, 
                  risk_score, data_json, tags_json))
            conn.commit()
            return cursor.lastrowid
    
    def get_analysis_by_hash(self, file_hash: str) -> Optional[AnalysisRecord]:
        """Get analysis record by file hash."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM analyses WHERE file_hash = ?",
                (file_hash,)
            ).fetchone()
            
            if row:
                return AnalysisRecord(
                    id=row["id"],
                    file_path=row["file_path"],
                    file_name=row["file_name"],
                    file_hash=row["file_hash"],
                    file_size=row["file_size"],
                    analysis_date=row["analysis_date"],
                    risk_score=row["risk_score"],
                    analysis_data=json.loads(row["analysis_data"] or "{}"),
                    tags=json.loads(row["tags"] or "[]")
                )
        return None
    
    def get_history(self, limit: int = 50, offset: int = 0) -> List[Dict]:
        """Get analysis history."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT id, file_path, file_name, file_hash, file_size,
                       analysis_date, risk_score, tags
                FROM analyses
                ORDER BY analysis_date DESC
                LIMIT ? OFFSET ?
            """, (limit, offset)).fetchall()
            
            return [
                {
                    "id": row["id"],
                    "file_path": row["file_path"],
                    "file_name": row["file_name"],
                    "file_hash": row["file_hash"],
                    "file_size": row["file_size"],
                    "analysis_date": row["analysis_date"],
                    "risk_score": row["risk_score"],
                    "tags": json.loads(row["tags"] or "[]")
                }
                for row in rows
            ]
    
    def search(
        self,
        query: str = None,
        min_risk: int = None,
        max_risk: int = None,
        tags: List[str] = None
    ) -> List[Dict]:
        """Search analyses with filters."""
        conditions = []
        params = []
        
        if query:
            conditions.append("(file_name LIKE ? OR file_path LIKE ?)")
            params.extend([f"%{query}%", f"%{query}%"])
        
        if min_risk is not None:
            conditions.append("risk_score >= ?")
            params.append(min_risk)
        
        if max_risk is not None:
            conditions.append("risk_score <= ?")
            params.append(max_risk)
        
        where_clause = " AND ".join(conditions) if conditions else "1=1"
        
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(f"""
                SELECT id, file_path, file_name, file_hash, file_size,
                       analysis_date, risk_score, tags
                FROM analyses
                WHERE {where_clause}
                ORDER BY analysis_date DESC
                LIMIT 100
            """, params).fetchall()
            
            results = []
            for row in rows:
                record_tags = json.loads(row["tags"] or "[]")
                # Filter by tags if specified
                if tags and not any(t in record_tags for t in tags):
                    continue
                results.append({
                    "id": row["id"],
                    "file_name": row["file_name"],
                    "file_hash": row["file_hash"],
                    "risk_score": row["risk_score"],
                    "analysis_date": row["analysis_date"],
                    "tags": record_tags
                })
            return results
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get analysis statistics."""
        with sqlite3.connect(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            
            avg_risk = conn.execute(
                "SELECT AVG(risk_score) FROM analyses"
            ).fetchone()[0] or 0
            
            high_risk = conn.execute(
                "SELECT COUNT(*) FROM analyses WHERE risk_score >= 70"
            ).fetchone()[0]
            
            today = datetime.now().strftime("%Y-%m-%d")
            today_count = conn.execute(
                "SELECT COUNT(*) FROM analyses WHERE analysis_date LIKE ?",
                (f"{today}%",)
            ).fetchone()[0]
            
            return {
                "total_analyses": total,
                "average_risk_score": round(avg_risk, 1),
                "high_risk_count": high_risk,
                "today_count": today_count
            }
    
    def add_recent_file(self, file_path: str):
        """Add file to recent files list."""
        file_name = os.path.basename(file_path)
        now = datetime.now().isoformat()
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT INTO recent_files (file_path, file_name, accessed_at)
                VALUES (?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    accessed_at = excluded.accessed_at
            """, (file_path, file_name, now))
            
            # Keep only last 20
            conn.execute("""
                DELETE FROM recent_files WHERE id NOT IN (
                    SELECT id FROM recent_files ORDER BY accessed_at DESC LIMIT 20
                )
            """)
            conn.commit()
    
    def get_recent_files(self, limit: int = 10) -> List[Dict]:
        """Get recent files list."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT file_path, file_name, accessed_at
                FROM recent_files
                ORDER BY accessed_at DESC
                LIMIT ?
            """, (limit,)).fetchall()
            
            return [
                {"file_path": row["file_path"], "file_name": row["file_name"],
                 "accessed_at": row["accessed_at"]}
                for row in rows
            ]
    
    def clear_history(self):
        """Clear all analysis history."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM analyses")
            conn.execute("DELETE FROM recent_files")
            conn.commit()
    
    def delete_analysis(self, record_id: int):
        """Delete a specific analysis record."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM analyses WHERE id = ?", (record_id,))
            conn.commit()


