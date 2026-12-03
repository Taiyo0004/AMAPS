"""Define the chat-model interface and a lightweight mock-backed wrapper."""

from typing import Protocol


class ChatModel(Protocol):
    """Interface expected from a chat model used by the agents."""

    def invoke(self, prompt: str) -> str:
        """Return a model response for the given prompt."""
        ...


class MockChatModel:
    """Return a fixed response for local orchestration tests."""

    def invoke(self, prompt: str) -> str:
        """Return the deterministic mock response."""
        return "Mock response"


class LLMWrapper:
    """Delegate prompts to a supplied model or the default mock."""

    def __init__(self, model: ChatModel | None = None):
        """Store the given model, falling back to the local mock."""
        self.model = model or MockChatModel()

    def invoke(self, prompt: str) -> str:
        """Send a prompt to the configured chat model."""
        return self.model.invoke(prompt)
