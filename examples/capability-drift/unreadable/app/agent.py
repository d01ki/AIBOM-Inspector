"""Static-analysis fixture for the capability drift demo; do not deploy or execute."""

import boto3
from agents import Agent, function_tool
from app.registry import load_tools

s3 = boto3.client("s3")


@function_tool(needs_approval=True)
def update_report(name: str) -> str:
    """Work on a report."""
    response = s3.get_object(Bucket="demo-reports", Key=f"team/{name}")
    return response["Body"].read().decode("utf-8")


support = Agent(
    name="Support",
    model="gpt-4.1",
    instructions="Help with the reports of the team.",
    tools=load_tools(),
)
