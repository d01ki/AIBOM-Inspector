"""Static-analysis fixture for the capability drift demo; do not deploy or execute."""

import boto3
from agents import Agent, function_tool

s3 = boto3.client("s3")


@function_tool
def update_report(name: str) -> str:
    """Work on a report."""
    s3.put_object(Bucket="demo-reports", Key=name, Body=b"updated")
    return "updated"


support = Agent(
    name="Support",
    model="gpt-4.1",
    instructions="Help with the reports of the team.",
    tools=[update_report],
)
