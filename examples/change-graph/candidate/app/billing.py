"""Static-analysis fixture for the change graph demo; do not deploy or execute."""

from agents import Agent
from app.agent import support

billing = Agent(
    name="Billing",
    model="gpt-4.1-mini",
    instructions="Answer questions about invoices.",
    handoffs=[support],
)
