"""Tests for BaseAgent.set_metadata validation."""
import pytest
from src.sdk.agent import BaseAgent


class TestAgentMetadata:
    def setup_method(self):
        class ConcreteAgent(BaseAgent):
            async def setup(self):
                pass
            async def handle_task(self, task):
                return None
            async def cleanup(self):
                pass
        self.agent = ConcreteAgent("test-1", "test-agent")

    def test_set_metadata_valid_key(self):
        self.agent.set_metadata("key1", "value1")
        assert self.agent.get_metadata("key1") == "value1"

    def test_set_metadata_empty_string_key_raises(self):
        with pytest.raises(ValueError, match="Metadata key must be a non-empty string"):
            self.agent.set_metadata("", "value")

    def test_set_metadata_whitespace_key_raises(self):
        with pytest.raises(ValueError, match="Metadata key must be a non-empty string"):
            self.agent.set_metadata("   ", "value")

    def test_set_metadata_none_key_raises(self):
        with pytest.raises(ValueError, match="Metadata key must be a non-empty string"):
            self.agent.set_metadata(None, "value")  # type: ignore
