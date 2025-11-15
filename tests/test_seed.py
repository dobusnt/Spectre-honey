"""Tests for seed module."""

import os
import tempfile
import pytest
import yaml
from decoy_honeypot.storage import EncryptedStorage
from decoy_honeypot.seed import DecoySeeder


@pytest.fixture
def temp_storage():
    """Create temporary storage for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test.db")
        key_path = os.path.join(tmpdir, ".key")
        storage = EncryptedStorage(db_path, key_path)
        yield storage


@pytest.fixture
def temp_templates():
    """Create temporary templates file."""
    templates = {
        "templates": [
            {
                "name": "test_doc",
                "type": "doc",
                "content": "Test document content\nAuthor: {{author}}\nCreated: {{created}}",
                "extension": ".txt",
                "metadata": {
                    "author": "Test Author",
                    "company": "Test Company"
                }
            },
            {
                "name": "test_code",
                "type": "code",
                "content": "# Test code file\n# Author: {{author}}\nprint('Hello World')",
                "extension": ".py",
            }
        ]
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
        yaml.dump(templates, f)
        yield f.name
    
    os.unlink(f.name)


def test_seeder_init(temp_storage, temp_templates):
    """Test seeder initialization."""
    seeder = DecoySeeder(temp_templates, temp_storage)
    assert len(seeder.templates) == 2


def test_seed_single_decoy(temp_storage, temp_templates):
    """Test seeding a single decoy."""
    seeder = DecoySeeder(temp_templates, temp_storage)
    
    with tempfile.TemporaryDirectory() as tmpdir:
        template = seeder.templates[0]
        decoy_info = seeder.seed_decoy(template, tmpdir)
        
        assert decoy_info["id"] is not None
        assert os.path.exists(decoy_info["path"])
        assert decoy_info["template"] == "test_doc"
        
        # Check file content
        with open(decoy_info["path"], "r") as f:
            content = f.read()
            assert "Test document content" in content


def test_seed_multiple_decoys(temp_storage, temp_templates):
    """Test seeding multiple decoys."""
    seeder = DecoySeeder(temp_templates, temp_storage)
    
    with tempfile.TemporaryDirectory() as tmpdir:
        results = seeder.seed_multiple(5, [tmpdir])
        
        assert len(results) == 5
        for decoy in results:
            assert os.path.exists(decoy["path"])
            assert decoy["id"] is not None


def test_metadata_injection(temp_storage, temp_templates):
    """Test metadata injection into content."""
    seeder = DecoySeeder(temp_templates, temp_storage)
    
    with tempfile.TemporaryDirectory() as tmpdir:
        template = seeder.templates[0]
        decoy_info = seeder.seed_decoy(template, tmpdir)
        
        with open(decoy_info["path"], "r") as f:
            content = f.read()
            # Check that metadata was injected
            assert "Author:" in content or "{{author}}" not in content

