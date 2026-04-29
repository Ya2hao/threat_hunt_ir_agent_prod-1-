import json, re

class ThreatReasoner:
    PATTERNS = [(r"powershell", "encoded_powershell"), (r"pastebin", "possible_c2")]

    def analyze(self, alert, evidence):
        score, tags, reasoning = 0, [], []
        blob = json.dumps({"alert": alert.model_dump(), "logs": evidence.logs, "traffic": evidence.traffic})
        for p, t in self.PATTERNS:
            if re.search(p, blob, re.I):
                score += 40
                tags.append(t)
                reasoning.append(f"matched {t}")
        if score >= 80:
            return {"verdict":"confirmed_threat","confidence":0.9,"summary":"confirmed threat","tags":tags,"reasoning":reasoning,"actions":[
                {"type":"block_ip","target":alert.ioc.get("src_ip")},
                {"type":"isolate_host","target":alert.ioc.get("hostname")}
            ]}
        return {"verdict":"suspicious","confidence":0.6,"summary":"needs review","tags":tags,"reasoning":reasoning,"actions":[{"type":"block_ip","target":alert.ioc.get("src_ip")}]}
