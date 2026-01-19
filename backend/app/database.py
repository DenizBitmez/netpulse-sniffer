from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy import Column, Integer, String, DateTime, Text
import datetime

DATABASE_URL = "sqlite+aiosqlite:///./netpulse.db"

engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

Base = declarative_base()

class PacketLog(Base):
    __tablename__ = "packets"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    src_ip = Column(String)
    dst_ip = Column(String)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String)
    payload_size = Column(Integer)
    summary = Column(Text)

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    severity = Column(String)  # HIGH, MEDIUM, LOW
    message = Column(String)
    source = Column(String, nullable=True) # e.g. IP address or interface

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
