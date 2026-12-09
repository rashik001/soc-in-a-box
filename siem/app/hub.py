"""Рассылка событий реального времени во все открытые вкладки (WebSocket)."""
import asyncio
import json
import logging

from fastapi import WebSocket

log = logging.getLogger("siem.ws")


class Hub:
    def __init__(self):
        self.clients: set[WebSocket] = set()

    async def join(self, ws: WebSocket) -> None:
        self.clients.add(ws)

    def leave(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def send(self, kind: str, data) -> None:
        if not self.clients:
            return
        msg = json.dumps({"type": kind, "data": data}, default=str, ensure_ascii=False)
        dead = []
        for ws in list(self.clients):
            try:
                await asyncio.wait_for(ws.send_text(msg), timeout=2)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.leave(ws)


hub = Hub()
