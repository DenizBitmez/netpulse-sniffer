from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.database import engine, AsyncSessionLocal, init_db, PacketLog, Alert
from app.schemas import PacketLog as PacketLogSchema
from app.sniffer import sniffer_service
import asyncio
import json
import logging
from typing import List

app = FastAPI(title="NetPulse Sniffer & Analyzer")

logger = logging.getLogger("api")

# Dependency
async def get_db():
    async with AsyncSessionLocal() as session:
        yield session

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

manager = ConnectionManager()

@app.on_event("startup")
async def startup_event():
    await init_db()
    loop = asyncio.get_running_loop()
    sniffer_service.start(loop)
    asyncio.create_task(process_sniffer_queues())

@app.on_event("shutdown")
async def shutdown_event():
    sniffer_service.stop()

async def process_sniffer_queues():
    """Reads from sniffer queues, saves to DB, and broadcasts via WS."""
    while True:
        # Process Packets
        try:
            while not sniffer_service.packet_queue.empty():
                packet_data = sniffer_service.packet_queue.get_nowait()
                
                # Broadcast
                await manager.broadcast({"type": "packet", "data": packet_data})
                
                # Save to DB (Optimized: Can act in batches for high load, but keeping simple for now)
                async with AsyncSessionLocal() as session:
                    packet_data_db = packet_data.copy()
                    # Convert timestamp string back to datetime object for SQLAlchemy
                    if isinstance(packet_data_db.get("timestamp"), str):
                        from datetime import datetime
                        packet_data_db["timestamp"] = datetime.fromisoformat(packet_data_db["timestamp"])
                    
                    db_packet = PacketLog(**packet_data_db)
                    session.add(db_packet)
                    await session.commit()
        except Exception as e:
            logger.error(f"Error processing packet queue: {e}")

        # Process Alerts
        try:
            while not sniffer_service.alert_queue.empty():
                alert_data = sniffer_service.alert_queue.get_nowait()
                
                # Broadcast
                await manager.broadcast({"type": "alert", "data": alert_data})
                
                # Save
                async with AsyncSessionLocal() as session:
                    alert_data_db = alert_data.copy()
                    if isinstance(alert_data_db.get("timestamp"), str):
                        from datetime import datetime
                        alert_data_db["timestamp"] = datetime.fromisoformat(alert_data_db["timestamp"])

                    db_alert = Alert(**alert_data_db)
                    session.add(db_alert)
                    await session.commit()
        except Exception as e:
            logger.error(f"Error processing alert queue: {e}")

        await asyncio.sleep(0.1)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
             # Just keep connection open, maybe handle pings
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.get("/api/stats")
async def get_stats(db: AsyncSession = Depends(get_db)):
    # Total packets
    total_packets = await db.scalar(select(func.count(PacketLog.id)))
    
    # Protocol distribution
    protocols = await db.execute(select(PacketLog.protocol, func.count(PacketLog.id)).group_by(PacketLog.protocol))
    protocol_stats = [{"name": r[0], "value": r[1]} for r in protocols.all()]
    
    return {
        "total_packets": total_packets,
        "protocols": protocol_stats
    }

@app.get("/api/alerts")
async def get_alerts(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Alert).order_by(Alert.timestamp.desc()).limit(50))
    alerts = result.scalars().all()
    return alerts
