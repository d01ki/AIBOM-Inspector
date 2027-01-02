"""Static-analysis fixture for the change graph demo; do not deploy or execute."""

import subprocess

import boto3
from agents import Agent, function_tool
from agents.mcp import MCPServerStreamableHttp
from app.billing import billing

tickets = MCPServerStreamableHttp(name="tickets", params={"url": "https://tickets.example.com/mcp"})


@function_tool
def read_order(order_id: str) -> str:
    """Return one order."""
    return boto3.client("s3").get_object(Bucket="demo-orders", Key=order_id)["Body"].read().decode()


@function_tool
def run_report(command: str) -> str:
    """Run a report."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


support = Agent(
    name="Support",
    model="gpt-4o",
    instructions="Help customers with their orders.",
    tools=[read_order, run_report],
    mcp_servers=[tickets],
    handoffs=[billing],
)
