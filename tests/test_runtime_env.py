"""Tests for AgentRuntime reserved environment variable protection.
Imports the runtime module directly to avoid package-level Unix-only deps."""
import sys
import importlib.util
import os

# Import runtime module directly (avoid agent/__init__.py which imports sandbox → resource)
module_name = "agent_runtime"
spec = importlib.util.spec_from_file_location(
    module_name,
    os.path.join(os.path.dirname(__file__), "..", "src", "agent", "runtime.py")
)
runtime = importlib.util.module_from_spec(spec)
sys.modules[module_name] = runtime
spec.loader.exec_module(runtime)

AgentRuntime = runtime.AgentRuntime


class TestReservedEnvProtection:
    def test_reserved_env_keys_filtered(self):
        """User-provided env with reserved keys should not override them."""
        malicious_env = {
            "AO_AGENT_ID": "malicious-value",
            "ORCHESTRATOR_SECRET": "stolen",
            "ORCH_API_KEY": "leaked",
            "MY_CUSTOM_VAR": "should-pass",
        }
        env = AgentRuntime._build_env("agent-123", malicious_env)
        # Reserved keys must be set to the agent_id, not malicious value
        assert env["AO_AGENT_ID"] == "agent-123"
        # Reserved user-provided keys should be filtered out, not present
        assert "ORCHESTRATOR_SECRET" not in env or env["ORCHESTRATOR_SECRET"] != "stolen"
        assert "ORCH_API_KEY" not in env or env["ORCH_API_KEY"] != "leaked"
        # Non-reserved user keys should pass through
        assert env.get("MY_CUSTOM_VAR") == "should-pass"

    def test_no_env_provided(self):
        """No user env should still set AO_AGENT_ID."""
        env = AgentRuntime._build_env("agent-456", None)
        assert env["AO_AGENT_ID"] == "agent-456"

    def test_empty_env_dict(self):
        """Empty user env should still set AO_AGENT_ID."""
        env = AgentRuntime._build_env("agent-789", {})
        assert env["AO_AGENT_ID"] == "agent-789"
