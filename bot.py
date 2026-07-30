import discord
import asyncio
import logging
from datetime import datetime
from siem import MaltrailMonitor
from llm import summarize_event
import config

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

intents = discord.Intents.default()
bot = discord.Client(intents=intents)
monitor = MaltrailMonitor(config.MALTRAIL_API)

async def process_alerts():
    """Background task: poll for new events and send to Discord."""
    await bot.wait_until_ready()
    channel = bot.get_channel(config.ALERT_CHANNEL_ID)
    if channel is None:
        logger.error("Alert channel not found!")
        return

    logger.info("Starting alert processor...")
    while not bot.is_closed():
        monitor.base_url = 'http://192.168.1.253:8338'

        new_events = await monitor.get_new_events()
        for event in new_events:
            # Call LLM to get summary/mitigation
            summary = await summarize_event(config.OPENROUTER_API_KEY, config.LLM_MODEL, event)
            if summary is None:
                summary = "LLM summary unavailable."

            # Parse the structured response (simple string splitting)
            parts = summary.split("Mitigation:", 1)
            summary_text = parts[0].replace("Summary:", "").strip()
            mitigation_text = parts[1].strip() if len(parts) > 1 else "No mitigation steps provided."

            # Build a Discord embed
            embed = discord.Embed(
                title=f"🚨 Maltrail Alert: {event.get('info', 'Unknown')}",
                color=discord.Color.red(),
                timestamp=datetime.utcnow()
            )
            embed.add_field(name="📋 Summary", value=summary_text, inline=False)
            embed.add_field(name="🛡️ Mitigation", value=mitigation_text, inline=False)
            embed.add_field(name="Details",
                            value=f"```json\n{str(event)[:1000]}\n```", inline=False)
            embed.set_footer(text=f"Event ID: {event.get('id')}")

            await channel.send(embed=embed)
            logger.info(f"Sent alert for event {event.get('id')}")

        await asyncio.sleep(30)  # poll every 30 seconds

@bot.event
async def on_ready():
    logger.info(f"Bot logged in as {bot.user}")
    bot.loop.create_task(process_alerts())

# Run the bot
bot.run(config.DISCORD_TOKEN)