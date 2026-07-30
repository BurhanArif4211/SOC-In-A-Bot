import aiohttp
import logging
import hashlib
import random
import string
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)

MALTRAIL_BASE_URL = "http://192.168.1.253:8338"
MALTRAIL_USER = "admin"
MALTRAIL_PASS = "changeme!"

class MaltrailMonitor:
    def __init__(self, base_url=MALTRAIL_BASE_URL, username=MALTRAIL_USER, password=MALTRAIL_PASS):
        self.base_url = base_url.rstrip('/')
        self.username = username
        self.password = password
        self.session_id = None
        self.last_login = None
        self.seen_event_lines = set()  # use raw line as dedup key

    def _generate_nonce(self, length=12):
        """Mimics JS nonceStr(12) - alphanumeric lowercase + digits."""
        chars = string.ascii_lowercase + string.digits
        return ''.join(random.choices(chars, k=length))

    def _compute_hash(self, password, nonce):
        """Computes h = sha256( sha256(password) + nonce ) as hex."""
        pw_hash = hashlib.sha256(password.encode()).hexdigest()
        combined = pw_hash + nonce
        return hashlib.sha256(combined.encode()).hexdigest()

    async def login(self):
        """Performs login and stores the session cookie."""
        nonce = self._generate_nonce()
        hash_val = self._compute_hash(self.password, nonce)

        payload = {
            "username": self.username,
            "hash": hash_val,
            "nonce": nonce
        }
        print(payload)
        async with aiohttp.ClientSession() as session:
            try:
                async with session.post(f"{self.base_url}/login", data=payload, timeout=10) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if "Login success" in text:
                            # Extract cookie from response headers
                            cookies = resp.cookies
                            if "maltrail_sessid" in cookies:
                                self.session_id = cookies["maltrail_sessid"].value
                            else:
                                # Fallback: parse Set-Cookie header manually
                                for cookie in resp.headers.getall("Set-Cookie", []):
                                    if "maltrail_sessid=" in cookie:
                                        self.session_id = cookie.split("maltrail_sessid=")[1].split(";")[0]
                                        break
                            self.last_login = datetime.now(timezone.utc)
                            logger.info(f"Login successful, session_id={self.session_id[:8]}...")
                            return True
                        else:
                            logger.error(f"Login unexpected response: {text}")
                    else:
                        logger.error(f"Login failed with status {resp.status}")
            except Exception as e:
                logger.error(f"Login error: {e}")
        return False

    async def _ensure_authenticated(self):
        """Re-login if no session or session expired (24h)."""
        if self.session_id is None or \
           (self.last_login and datetime.now(timezone.utc) - self.last_login > timedelta(hours=23)):
            await self.login()

    async def fetch_events(self, date_str=None):
        """
        Fetches events for a given date (defaults to today).
        Returns raw text response (lines) or empty string on failure.
        """
        await self._ensure_authenticated()
        if not self.session_id:
            return ""

        if not date_str:
            date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        cookies = {"maltrail_sessid": self.session_id}
        headers = {"Cookie": f"maltrail_sessid={self.session_id}"}
        async with aiohttp.ClientSession(cookies=cookies) as session:
            try:
                async with session.get(f"{self.base_url}/events",
                                       params={"date": date_str},
                                       timeout=10) as resp:
                    if resp.status == 401:
                        logger.warning("Session expired, re-logging in...")
                        self.session_id = None
                        await self.login()
                        # Retry once
                        return await self.fetch_events(date_str)
                    elif resp.status == 200:
                        return await resp.text()
                    else:
                        logger.error(f"Fetch events returned {resp.status}")
            except Exception as e:
                logger.error(f"Fetch events error: {e}")
        return ""

    def parse_event_line(self, line):
        """
        Converts a raw event line into a dict for LLM.
        Format: "timestamp" sensor src_ip src_port dst_ip dst_port proto "IP" ip_repeated "info" (category)
        Example: "2026-07-28 19:03:02.707688" burver 192.168.1.254 52780 192.168.1.253 5904 TCP IP 192.168.1.254 "potential port scanning" (heuristic)
        """
        parts = line.strip().split('"')
        if len(parts) >= 7:
            timestamp = parts[1]
            rest = parts[2].strip().split()
            # After timestamp, we have: sensor, src_ip, src_port, dst_ip, dst_port, proto, "IP", ip2, "info", (category)
            # The rest list: ['burver', '192.168.1.254', '52780', '192.168.1.253', '5904', 'TCP', 'IP', '192.168.1.254']
            # Then the info is in parts[3] if there is a quoted info, else maybe not.
            # Actually the string: ... TCP IP 192.168.1.254 "potential port scanning" (heuristic)
            # So after proto, there's a literal "IP", then an IP, then a quoted string, then a parenthesised category.
            if len(rest) >= 8:
                sensor = rest[0]
                src_ip = rest[1]
                src_port = rest[2]
                dst_ip = rest[3]
                dst_port = rest[4]
                proto = rest[5]
                # rest[6] is "IP", rest[7] is the repeated IP (probably attacker), skip
                info = parts[3] if len(parts) > 3 else ""
                category = parts[4].strip("() ") if len(parts) > 4 else "heuristic"
                return {
                    "timestamp": timestamp,
                    "sensor": sensor,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "proto": proto,
                    "info": info,
                    "category": category,
                    "raw": line
                }
        # Fallback: just keep raw line
        return {"raw": line, "timestamp": datetime.now(timezone.utc).isoformat(), "info": line}

    async def get_new_events(self):
        """Fetches today's events, returns list of new event dicts (by line dedup)."""
        raw = await self.fetch_events()
        if not raw:
            return []
        lines = [line for line in raw.split('\n') if line.strip()]
        new_events = []
        for line in lines:
            if line not in self.seen_event_lines:
                self.seen_event_lines.add(line)
                event = self.parse_event_line(line)
                new_events.append(event)
        return new_events