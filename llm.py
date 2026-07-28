import aiohttp
import logging

logger = logging.getLogger(__name__)

async def summarize_event(api_key, model, event):
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }
    prompt = f"""You are a senior SOC analyst. Given this security event, provide:
1. A one-sentence summary that a junior IT person can understand.
2. Exactly three concise, actionable mitigation steps.

Event JSON:
{event}

Respond in this exact format:
Summary: <summary>
Mitigation:
1. <step>
2. <step>
3. <step>"""

    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.3,
        "max_tokens": 500
    }

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post("https://openrouter.ai/api/v1/chat/completions",
                                    headers=headers, json=payload, timeout=30) as resp:
                data = await resp.json()
                content = data["choices"][0]["message"]["content"]
                return content
        except Exception as e:
            logger.error(f"LLM request failed: {e}")
            return None