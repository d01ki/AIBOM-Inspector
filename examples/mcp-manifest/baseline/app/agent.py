"""Static-analysis fixture for the MCP manifest demo; do not deploy or execute."""

from agents import Agent
from agents.mcp import MCPServerStreamableHttp

tickets = MCPServerStreamableHttp(name="tickets", params={"url": "https://tickets.example.com/mcp"})

support = Agent(
    name="Support",
    model="gpt-4.1",
    instructions="Help customers with their tickets.",
    mcp_servers=[tickets],
)
