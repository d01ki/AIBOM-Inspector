"""Static-analysis fixture for the change graph demo; do not deploy or execute."""

import boto3
from agents import Agent, function_tool
from agents.mcp import MCPServerStreamableHttp
from app.billing import billing
from company_tools import load_tools

tickets = MCPServerStreamableHttp(name="tickets", params={"url": "https://tickets.example.com/mcp"})


@function_tool
def read_order(order_id: str) -> str:
    """Return one order."""
    return boto3.client("s3").get_object(Bucket="demo-orders", Key=order_id)["Body"].read().decode()


@function_tool
def lookup_faq(topic: str) -> str:
    """Return a fixed answer."""
    return {"returns": "30 days"}.get(topic, "unknown")


support = Agent(
    name="Support",
    model="gpt-4.1",
    instructions="Help customers with their orders.",
    tools=load_tools(),
    mcp_servers=[tickets],
    handoffs=[billing],
)
