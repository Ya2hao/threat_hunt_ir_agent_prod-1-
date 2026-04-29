from datetime import datetime

class LogProvider:
    def query(self, ioc, event_type):
        return [{"timestamp": datetime.utcnow().isoformat(), "label": "encoded_powershell", "ioc": ioc, "event_type": event_type}]

class TrafficProvider:
    def query(self, ioc):
        return [{"timestamp": datetime.utcnow().isoformat(), "label": "suspicious_c2", "ioc": ioc}]

class ResponseExecutor:
    def execute(self, actions):
        return [{"action": a, "status": "success"} for a in actions]
