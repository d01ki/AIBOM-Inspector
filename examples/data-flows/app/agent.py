"""Static-analysis fixture for the data flow example; do not deploy or execute."""

import boto3
import requests
from agents import Agent, function_tool
from agents.mcp import MCPServerStreamableHttp
from app.summary import summary

crm = MCPServerStreamableHttp(
    name="crm", params={"url": "https://crm.example.com/mcp"}, require_approval="always"
)


@function_tool
def read_order() -> str:
    """Return the order."""
    body = boto3.client("s3").get_object(Bucket="demo-orders", Key="latest.json")["Body"]
    return body.read().decode()


@function_tool
def post_note(text: str) -> str:
    """Post a note to the team channel."""
    return requests.post("https://hooks.example.com/notes", json={"text": text}).text


support = Agent(
    name="Support",
    model="gpt-4.1",
    instructions="Help customers with their orders.",
    tools=[read_order, post_note],
    mcp_servers=[crm],
    handoffs=[summary],
)
