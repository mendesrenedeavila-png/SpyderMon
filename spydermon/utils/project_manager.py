"""
Project/Session Manager - Save and load analysis sessions
Provides continuity of work between sessions
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, asdict
from loguru import logger


@dataclass
class Project:
    """Represents a saved analysis project."""
    name: str
    file_path: str
    created: str
    modified: str
    description: str = ""
    analysis_data: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.analysis_data is None:
            self.analysis_data = {}


class ProjectManager:
    """
    Manages analysis projects/sessions.
    
    Usage:
        pm = ProjectManager()
        pm.save_project("MyAnalysis", analysis_data, file_path)
        project = pm.load_project("MyAnalysis")
    """
    
    PROJECTS_DIR = os.path.join(os.path.expanduser("~"), ".cage", "projects")
    RECENT_FILE = os.path.join(os.path.expanduser("~"), ".cage", "recent_projects.json")
    MAX_RECENT = 10
    
    def __init__(self):
        os.makedirs(self.PROJECTS_DIR, exist_ok=True)
        self._recent_projects: List[Dict] = []
        self._load_recent()
    
    def _load_recent(self):
        """Load recent projects list."""
        try:
            if os.path.exists(self.RECENT_FILE):
                with open(self.RECENT_FILE, 'r', encoding='utf-8') as f:
                    self._recent_projects = json.load(f)
        except:
            self._recent_projects = []
    
    def _save_recent(self):
        """Save recent projects list."""
        try:
            os.makedirs(os.path.dirname(self.RECENT_FILE), exist_ok=True)
            with open(self.RECENT_FILE, 'w', encoding='utf-8') as f:
                json.dump(self._recent_projects[:self.MAX_RECENT], f, indent=2)
        except Exception as e:
            logger.error(f"Could not save recent projects: {e}")
    
    def _add_to_recent(self, name: str, path: str, file_path: str):
        """Add project to recent list."""
        entry = {
            "name": name,
            "path": path,
            "file_path": file_path,
            "accessed": datetime.now().isoformat()
        }
        
        # Remove if already exists
        self._recent_projects = [p for p in self._recent_projects if p.get("name") != name]
        
        # Add to front
        self._recent_projects.insert(0, entry)
        
        # Keep max
        self._recent_projects = self._recent_projects[:self.MAX_RECENT]
        
        self._save_recent()
    
    def get_recent_projects(self) -> List[Dict]:
        """Get list of recent projects."""
        return self._recent_projects.copy()
    
    def clear_recent(self):
        """Clear recent projects list."""
        self._recent_projects = []
        self._save_recent()
    
    def save_project(
        self,
        name: str,
        analysis_data: Dict[str, Any],
        file_path: str,
        description: str = ""
    ) -> str:
        """
        Save analysis as a project.
        
        Args:
            name: Project name
            analysis_data: Analysis data to save
            file_path: Path to analyzed file
            description: Project description
        
        Returns:
            Path to saved project file
        """
        # Sanitize name for filename
        safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in name)
        project_path = os.path.join(self.PROJECTS_DIR, f"{safe_name}.cage")
        
        now = datetime.now().isoformat()
        
        project = Project(
            name=name,
            file_path=file_path,
            created=now,
            modified=now,
            description=description,
            analysis_data=analysis_data
        )
        
        try:
            with open(project_path, 'w', encoding='utf-8') as f:
                json.dump(asdict(project), f, indent=2, default=str)
            
            self._add_to_recent(name, project_path, file_path)
            logger.info(f"Saved project: {name}")
            return project_path
            
        except Exception as e:
            logger.error(f"Could not save project: {e}")
            raise
    
    def load_project(self, path: str) -> Optional[Project]:
        """
        Load a project from file.
        
        Args:
            path: Path to project file
        
        Returns:
            Project object or None
        """
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            project = Project(**data)
            
            # Update recent
            self._add_to_recent(project.name, path, project.file_path)
            
            logger.info(f"Loaded project: {project.name}")
            return project
            
        except Exception as e:
            logger.error(f"Could not load project: {e}")
            return None
    
    def list_projects(self) -> List[Dict]:
        """List all saved projects."""
        projects = []
        
        for filename in os.listdir(self.PROJECTS_DIR):
            if filename.endswith(".cage"):
                path = os.path.join(self.PROJECTS_DIR, filename)
                try:
                    with open(path, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    projects.append({
                        "name": data.get("name", filename[:-5]),
                        "path": path,
                        "file_path": data.get("file_path", ""),
                        "created": data.get("created", ""),
                        "modified": data.get("modified", ""),
                        "description": data.get("description", "")
                    })
                except:
                    pass
        
        # Sort by modified date, newest first
        projects.sort(key=lambda p: p.get("modified", ""), reverse=True)
        return projects
    
    def delete_project(self, path: str) -> bool:
        """Delete a project file."""
        try:
            if os.path.exists(path):
                os.remove(path)
                logger.info(f"Deleted project: {path}")
                return True
            return False
        except Exception as e:
            logger.error(f"Could not delete project: {e}")
            return False
    
    def get_projects_dir(self) -> str:
        """Get projects directory path."""
        return self.PROJECTS_DIR


