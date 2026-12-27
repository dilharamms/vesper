"""Optional MCP bridge for AI agent tool calls (M4 expansion)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class McpBridgeConfig:
    control_plane_url: str = "http://127.0.0.1:7788"
    server_name: str = "vesper-control-plane"
