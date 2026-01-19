from pydantic import BaseModel
from datetime import datetime
from typing import Optional

class PacketLogBase(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    payload_size: int
    summary: str

class PacketLogCreate(PacketLogBase):
    pass

class PacketLog(PacketLogBase):
    id: int
    timestamp: datetime
    class Config:
        from_attributes = True

class AlertBase(BaseModel):
    severity: str
    message: str
    source: Optional[str] = None

class AlertCreate(AlertBase):
    pass

class Alert(AlertBase):
    id: int
    timestamp: datetime
    class Config:
        from_attributes = True
