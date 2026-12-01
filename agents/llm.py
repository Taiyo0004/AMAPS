from typing import Protocol


class ChatModel(Protocol):
    def invoke(self, prompt: str) -> str: ...


class MockChatModel:
    def invoke(self, prompt: str) -> str:
        return "Mock response"


class LLMWrapper:
    def __init__(self, model: ChatModel | None = None):
        self.model = model or MockChatModel()

    def invoke(self, prompt: str) -> str:
        return self.model.invoke(prompt)
