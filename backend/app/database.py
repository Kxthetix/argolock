from __future__ import annotations

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from loguru import logger

from app.config import settings

_client: AsyncIOMotorClient | None = None
_db: AsyncIOMotorDatabase | None = None


async def connect_db() -> None:
    global _client, _db
    logger.info(f"Connecting to MongoDB: {settings.mongodb_url}")
    _client = AsyncIOMotorClient(settings.mongodb_url)
    _db = _client[settings.mongodb_db]
    # Create indexes
    await _db["scans"].create_index("id", unique=True)
    await _db["findings"].create_index("scan_id")
    await _db["findings"].create_index([("scan_id", 1), ("severity", -1)])
    await _db["reports"].create_index("scan_id", unique=True)
    await _db["users"].create_index("email", unique=True)
    await _db["target_authorizations"].create_index("asset_id", unique=True)
    await _db["target_authorizations"].create_index("hostname_or_ip")
    await _db["testing_approvals"].create_index("id", unique=True)
    await _db["testing_approvals"].create_index("finding_id")
    await _db["evidence_records"].create_index("id", unique=True)
    await _db["evidence_records"].create_index("finding_id")
    await _db["vapt_audit_logs"].create_index("id", unique=True)
    await _db["vapt_audit_logs"].create_index("asset_id")
    await _db["risk_assets"].create_index("id", unique=True)
    await _db["risk_assessments"].create_index("id", unique=True)
    await _db["risk_assessments"].create_index("scan_id")
    await _db["financial_simulations"].create_index("id", unique=True)
    await _db["risk_register"].create_index("id", unique=True)
    await _db["soc_incidents"].create_index("id", unique=True)
    await _db["compliance_controls"].create_index("control_id", unique=True)
    logger.info("✅ MongoDB connected and indexes created")


async def disconnect_db() -> None:
    global _client
    if _client:
        _client.close()
        logger.info("MongoDB disconnected")


def get_db() -> AsyncIOMotorDatabase:
    if _db is None:
        raise RuntimeError("Database not connected. Call connect_db() first.")
    return _db
