"""Decoy file generation with template support."""

import os
import uuid
import hashlib
import yaml
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
import getpass


class DecoySeeder:
    """Generate and place decoy files based on templates."""
    
    def __init__(self, templates_path: str, storage):
        """Initialize decoy seeder.
        
        Args:
            templates_path: Path to YAML file containing decoy templates
            storage: EncryptedStorage instance for registering decoys
        """
        self.templates_path = templates_path
        self.storage = storage
        self.templates: List[Dict[str, Any]] = []
        self._load_templates()
    
    def _load_templates(self) -> None:
        """Load decoy templates from YAML file."""
        if not os.path.exists(self.templates_path):
            raise FileNotFoundError(f"Templates file not found: {self.templates_path}")
        
        with open(self.templates_path, "r") as f:
            data = yaml.safe_load(f) or {}
        
        self.templates = data.get("templates", [])
    
    def _generate_metadata(self, template: Dict[str, Any]) -> Dict[str, Any]:
        """Generate realistic metadata for a decoy file.
        
        Args:
            template: Template dictionary
            
        Returns:
            Metadata dictionary
        """
        metadata = template.get("metadata", {}).copy()
        
        # Add timestamps
        now = datetime.now()
        metadata["created"] = now.strftime("%Y-%m-%d %H:%M:%S")
        metadata["modified"] = now.strftime("%Y-%m-%d %H:%M:%S")
        
        # Add author information
        if "author" not in metadata:
            metadata["author"] = getpass.getuser()
        
        # Add fake email if not present
        if "email" not in metadata and "author" in metadata:
            metadata["email"] = f"{metadata['author'].lower().replace(' ', '.')}@company.local"
        
        # Add company/organization
        if "company" not in metadata:
            metadata["company"] = "Acme Corporation"
        
        return metadata
    
    def _inject_metadata(self, content: str, metadata: Dict[str, Any]) -> str:
        """Inject metadata into file content based on file type.
        
        Args:
            content: Original template content
            metadata: Metadata dictionary
            
        Returns:
            Content with injected metadata
        """
        # For text-based files, inject metadata as comments or headers
        result = content
        
        # Inject metadata for different file types
        if metadata.get("type") in ["code", "credentials", "database"]:
            # Add header comments
            header = f"""# Generated: {metadata.get('created', '')}
# Author: {metadata.get('author', '')}
# Email: {metadata.get('email', '')}
# Company: {metadata.get('company', '')}
#
"""
            result = header + result
        
        # Replace placeholders
        for key, value in metadata.items():
            placeholder = f"{{{{{key}}}}}"
            result = result.replace(placeholder, str(value))
        
        return result
    
    def _calculate_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of a file.
        
        Args:
            file_path: Path to file
            
        Returns:
            SHA-256 hash as hex string
        """
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def seed_decoy(self, template: Dict[str, Any], target_dir: str, filename: Optional[str] = None) -> Dict[str, Any]:
        """Generate and place a single decoy file.
        
        Args:
            template: Template dictionary
            target_dir: Target directory for the decoy
            filename: Optional custom filename (otherwise generated)
            
        Returns:
            Dictionary with decoy information
        """
        # Create target directory if it doesn't exist
        os.makedirs(target_dir, exist_ok=True)
        
        # Generate filename
        if not filename:
            base_name = template.get("name", "decoy")
            extension = template.get("extension", ".txt")
            filename = f"{base_name}_{uuid.uuid4().hex[:8]}{extension}"
        
        file_path = os.path.join(target_dir, filename)
        
        # Generate metadata
        metadata = self._generate_metadata(template)
        metadata["type"] = template.get("type", "document")
        
        # Get content and inject metadata
        content = template.get("content", "")
        content = self._inject_metadata(content, metadata)
        
        # Write decoy file
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        
        # Set file timestamps to make it look realistic
        try:
            # Set modification time to metadata time
            mod_time = datetime.strptime(metadata["modified"], "%Y-%m-%d %H:%M:%S").timestamp()
            os.utime(file_path, (mod_time, mod_time))
        except (OSError, ValueError):
            pass  # Ignore errors setting timestamps
        
        # Calculate hash
        file_hash = self._calculate_hash(file_path)
        
        # Generate decoy ID
        decoy_id = str(uuid.uuid4())
        
        # Register in database
        self.storage.register_decoy(
            decoy_id=decoy_id,
            path=os.path.abspath(file_path),
            template_name=template.get("name", "unknown"),
            initial_hash=file_hash
        )
        
        return {
            "id": decoy_id,
            "path": os.path.abspath(file_path),
            "filename": filename,
            "template": template.get("name"),
            "hash": file_hash,
            "metadata": metadata,
        }
    
    def seed_multiple(self, count: int, target_dirs: List[str], template_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        """Generate multiple decoy files.
        
        Args:
            count: Number of decoys to generate
            target_dirs: List of target directories
            template_filter: Optional template name to filter by
            
        Returns:
            List of decoy information dictionaries
        """
        # Filter templates if needed
        available_templates = self.templates
        if template_filter:
            available_templates = [t for t in self.templates if t.get("name") == template_filter]
        
        if not available_templates:
            raise ValueError("No templates available")
        
        results = []
        target_dir_index = 0
        
        for i in range(count):
            # Rotate through target directories
            target_dir = target_dirs[target_dir_index % len(target_dirs)]
            target_dir_index += 1
            
            # Rotate through templates
            template = available_templates[i % len(available_templates)]
            
            decoy_info = self.seed_decoy(template, target_dir)
            results.append(decoy_info)
        
        return results

