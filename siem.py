import aiohttp
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class MaltrailMonitor:
    def __init__(self, api_url):
        self.api_url = api_url
        self.seen_ids = set()

    async def fetch_events(self):
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.api_url, timeout=10) as resp:
                    events = await resp.json()
            except Exception as e:
                logger.error(f"Failed to fetch Maltrail events: {e}")
                return []
        return events

    async def get_new_events(self):
        events = await self.fetch_events()
        new_events = []
        for ev in events:
            if ev.get("id") not in self.seen_ids:
                self.seen_ids.add(ev["id"])
                new_events.append(ev)
        return new_events