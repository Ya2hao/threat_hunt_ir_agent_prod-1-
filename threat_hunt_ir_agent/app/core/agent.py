from app.core.models import Evidence
from app.connectors.providers import LogProvider, TrafficProvider, ResponseExecutor
from app.core.reasoner import ThreatReasoner

class ThreatHuntIRAgent:
    def __init__(self):
        self.log_provider = LogProvider()
        self.traffic_provider = TrafficProvider()
        self.reasoner = ThreatReasoner()
        self.executor = ResponseExecutor()

    def handle_alert(self, alert):
        logs = self.log_provider.query(alert.ioc, alert.event_type)
        traffic = self.traffic_provider.query(alert.ioc)
        evidence = Evidence(logs=logs, traffic=traffic)
        result = self.reasoner.analyze(alert, evidence)
        result["response_actions"] = self.executor.execute(result["actions"])
        return result
