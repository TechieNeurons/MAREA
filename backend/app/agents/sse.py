import asyncio
from typing import AsyncGenerator
import json

class SSEManager:
    def __init__(self):
        # A dictionary mapping analysis_id to a list of queues
        self.listeners = {}

    def add_listener(self, analysis_id: str) -> asyncio.Queue:
        if analysis_id not in self.listeners:
            self.listeners[analysis_id] = []
        queue = asyncio.Queue()
        self.listeners[analysis_id].append(queue)
        return queue

    def remove_listener(self, analysis_id: str, queue: asyncio.Queue):
        if analysis_id in self.listeners:
            if queue in self.listeners[analysis_id]:
                self.listeners[analysis_id].remove(queue)
            if not self.listeners[analysis_id]:
                del self.listeners[analysis_id]

    async def publish(self, analysis_id: str, event: str, data: dict):
        if analysis_id in self.listeners:
            message = f"event: {event}\ndata: {json.dumps(data)}\n\n"
            for queue in self.listeners[analysis_id]:
                await queue.put(message)

sse_manager = SSEManager()
