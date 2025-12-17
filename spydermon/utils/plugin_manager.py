"""
Plugin System - Extensible plugin architecture for Cage
Allows loading custom analysis modules
"""

import os
import importlib.util
import json
from typing import List, Dict, Any, Optional, Callable
from dataclasses import dataclass
from abc import ABC, abstractmethod
from loguru import logger


@dataclass
class PluginInfo:
    """Information about a loaded plugin."""
    name: str
    version: str
    author: str
    description: str
    path: str
    enabled: bool = True
    

class CagePlugin(ABC):
    """
    Base class for Cage plugins.
    
    To create a plugin:
    1. Create a Python file in ~/.cage/plugins/
    2. Define a class that inherits from CagePlugin
    3. Implement required methods
    4. Create plugin.json with metadata
    
    Example plugin.json:
    {
        "name": "MyPlugin",
        "version": "1.0.0",
        "author": "Author Name",
        "description": "Plugin description",
        "main": "my_plugin.py",
        "class": "MyPlugin"
    }
    """
    
    @property
    @abstractmethod
    def name(self) -> str:
        """Plugin name."""
        pass
    
    @property
    @abstractmethod
    def version(self) -> str:
        """Plugin version."""
        pass
    
    def on_load(self):
        """Called when plugin is loaded."""
        pass
    
    def on_unload(self):
        """Called when plugin is unloaded."""
        pass
    
    def on_file_loaded(self, file_path: str, analysis_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Called when a file is loaded for analysis.
        
        Args:
            file_path: Path to the analyzed file
            analysis_data: Current analysis data
        
        Returns:
            Modified or additional analysis data
        """
        return {}
    
    def on_analysis_complete(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Called when analysis is complete.
        
        Args:
            results: Analysis results
        
        Returns:
            Additional results to merge
        """
        return {}
    
    def get_menu_actions(self) -> List[Dict]:
        """
        Return menu actions to add to GUI.
        
        Returns:
            List of dicts with 'name', 'shortcut', 'callback'
        """
        return []
    
    def get_tab_widget(self) -> Optional[Any]:
        """
        Return a widget to add as a tab.
        
        Returns:
            QWidget instance or None
        """
        return None


class PluginManager:
    """
    Manages loading and execution of plugins.
    
    Usage:
        pm = PluginManager()
        pm.load_plugins()
        pm.execute_hook('on_file_loaded', file_path, data)
    """
    
    PLUGINS_DIR = os.path.join(os.path.expanduser("~"), ".cage", "plugins")
    CONFIG_FILE = os.path.join(os.path.expanduser("~"), ".cage", "plugins.json")
    
    def __init__(self):
        self._plugins: Dict[str, CagePlugin] = {}
        self._plugin_info: Dict[str, PluginInfo] = {}
        self._enabled_plugins: List[str] = []
        self._load_config()
        os.makedirs(self.PLUGINS_DIR, exist_ok=True)
    
    def _load_config(self):
        """Load plugin configuration."""
        try:
            if os.path.exists(self.CONFIG_FILE):
                with open(self.CONFIG_FILE, 'r') as f:
                    config = json.load(f)
                    self._enabled_plugins = config.get("enabled", [])
        except:
            self._enabled_plugins = []
    
    def _save_config(self):
        """Save plugin configuration."""
        try:
            os.makedirs(os.path.dirname(self.CONFIG_FILE), exist_ok=True)
            with open(self.CONFIG_FILE, 'w') as f:
                json.dump({"enabled": self._enabled_plugins}, f, indent=2)
        except Exception as e:
            logger.error(f"Could not save plugin config: {e}")
    
    def discover_plugins(self) -> List[PluginInfo]:
        """
        Discover available plugins in plugins directory.
        
        Returns:
            List of PluginInfo for discovered plugins
        """
        plugins = []
        
        if not os.path.exists(self.PLUGINS_DIR):
            return plugins
        
        for item in os.listdir(self.PLUGINS_DIR):
            plugin_dir = os.path.join(self.PLUGINS_DIR, item)
            
            if os.path.isdir(plugin_dir):
                manifest_path = os.path.join(plugin_dir, "plugin.json")
                if os.path.exists(manifest_path):
                    try:
                        with open(manifest_path, 'r') as f:
                            manifest = json.load(f)
                        
                        info = PluginInfo(
                            name=manifest.get("name", item),
                            version=manifest.get("version", "1.0.0"),
                            author=manifest.get("author", "Unknown"),
                            description=manifest.get("description", ""),
                            path=plugin_dir,
                            enabled=manifest.get("name", item) in self._enabled_plugins
                        )
                        plugins.append(info)
                        
                    except Exception as e:
                        logger.warning(f"Could not load plugin manifest: {e}")
        
        return plugins
    
    def load_plugin(self, plugin_path: str) -> bool:
        """
        Load a single plugin.
        
        Args:
            plugin_path: Path to plugin directory
        
        Returns:
            True if loaded successfully
        """
        try:
            manifest_path = os.path.join(plugin_path, "plugin.json")
            
            if not os.path.exists(manifest_path):
                logger.warning(f"No plugin.json in {plugin_path}")
                return False
            
            with open(manifest_path, 'r') as f:
                manifest = json.load(f)
            
            main_file = manifest.get("main", "main.py")
            class_name = manifest.get("class", "Plugin")
            plugin_name = manifest.get("name", os.path.basename(plugin_path))
            
            # Load the module
            module_path = os.path.join(plugin_path, main_file)
            if not os.path.exists(module_path):
                logger.warning(f"Plugin main file not found: {module_path}")
                return False
            
            spec = importlib.util.spec_from_file_location(plugin_name, module_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            # Get the plugin class
            plugin_class = getattr(module, class_name, None)
            if plugin_class is None:
                logger.warning(f"Plugin class {class_name} not found")
                return False
            
            # Instantiate
            plugin = plugin_class()
            
            # Call on_load
            plugin.on_load()
            
            # Store
            self._plugins[plugin_name] = plugin
            self._plugin_info[plugin_name] = PluginInfo(
                name=plugin_name,
                version=manifest.get("version", "1.0.0"),
                author=manifest.get("author", "Unknown"),
                description=manifest.get("description", ""),
                path=plugin_path,
                enabled=True
            )
            
            logger.info(f"Loaded plugin: {plugin_name}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to load plugin: {e}")
            return False
    
    def load_plugins(self):
        """Load all enabled plugins."""
        for info in self.discover_plugins():
            if info.enabled:
                self.load_plugin(info.path)
    
    def unload_plugin(self, plugin_name: str) -> bool:
        """Unload a plugin."""
        if plugin_name in self._plugins:
            try:
                self._plugins[plugin_name].on_unload()
            except:
                pass
            del self._plugins[plugin_name]
            del self._plugin_info[plugin_name]
            logger.info(f"Unloaded plugin: {plugin_name}")
            return True
        return False
    
    def enable_plugin(self, plugin_name: str):
        """Enable a plugin."""
        if plugin_name not in self._enabled_plugins:
            self._enabled_plugins.append(plugin_name)
            self._save_config()
    
    def disable_plugin(self, plugin_name: str):
        """Disable a plugin."""
        if plugin_name in self._enabled_plugins:
            self._enabled_plugins.remove(plugin_name)
            self._save_config()
            if plugin_name in self._plugins:
                self.unload_plugin(plugin_name)
    
    def execute_hook(self, hook_name: str, *args, **kwargs) -> Dict[str, Any]:
        """
        Execute a hook on all loaded plugins.
        
        Args:
            hook_name: Name of the hook method
            *args, **kwargs: Arguments to pass to hook
        
        Returns:
            Combined results from all plugins
        """
        results = {}
        
        for name, plugin in self._plugins.items():
            try:
                hook = getattr(plugin, hook_name, None)
                if hook and callable(hook):
                    result = hook(*args, **kwargs)
                    if result:
                        results[name] = result
            except Exception as e:
                logger.error(f"Plugin {name} error in {hook_name}: {e}")
        
        return results
    
    def get_loaded_plugins(self) -> List[PluginInfo]:
        """Get list of loaded plugins."""
        return list(self._plugin_info.values())
    
    def get_menu_actions(self) -> List[Dict]:
        """Get menu actions from all plugins."""
        actions = []
        for plugin in self._plugins.values():
            try:
                actions.extend(plugin.get_menu_actions())
            except:
                pass
        return actions
    
    def get_plugin_tabs(self) -> List[tuple]:
        """Get tabs from all plugins."""
        tabs = []
        for name, plugin in self._plugins.items():
            try:
                widget = plugin.get_tab_widget()
                if widget:
                    tabs.append((name, widget))
            except:
                pass
        return tabs


