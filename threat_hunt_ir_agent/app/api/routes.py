from fastapi import APIRouter, HTTPException
from app.core.models import AlertIn
from app.core.agent import ThreatHuntIRAgent

router = APIRouter()
agent = ThreatHuntIRAgent()

@router.post("/alert")
def receive_alert(alert: AlertIn):
    try:
        return agent.handle_alert(alert)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
