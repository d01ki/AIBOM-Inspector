"""Static-analysis fixture for the data flow example; do not deploy or execute."""

from agents import Agent

summary = Agent(
    name="Summary",
    model="gpt-4.1-mini",
    instructions="Summarize the conversation.",
)
