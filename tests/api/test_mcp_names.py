from __future__ import annotations

import pytest

from mcp import settings as mcp_settings
from mcp import stdio
from mcp.result import ToolResult

pytestmark = pytest.mark.api


def test_the_server_and_its_stdio_command_carry_the_new_name():
    assert mcp_settings.SERVER_NAME == "perimetrix"
    assert "-e PERIMETRIX_MCP_TOKEN " in mcp_settings.stdio_command()


@pytest.mark.parametrize(
    ("env", "token"),
    [
        ({"PERIMETRIX_MCP_TOKEN": " new "}, "new"),
        ({"RENGINE_MCP_TOKEN": "old"}, "old"),
        ({"PERIMETRIX_MCP_TOKEN": "new", "RENGINE_MCP_TOKEN": "old"}, "new"),
        ({}, ""),
    ],
)
def test_the_stdio_token_is_read_under_either_name(monkeypatch, env, token):
    monkeypatch.delenv("PERIMETRIX_MCP_TOKEN", raising=False)
    monkeypatch.delenv("RENGINE_MCP_TOKEN", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert stdio.service_token() == token


def test_a_result_links_back_under_the_new_key():
    body = ToolResult(summary="1 row", pivot="https://asm.example.com/x").payload()
    assert body["open_in_perimetrix"] == "https://asm.example.com/x"
    assert "open_in_rengine" not in body
