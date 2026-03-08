import json
from typing import List
from core.result import Vulnerability

def to_json(vulnabilities:List[Vulnerability])->str:
    return json.dumps([v.to_dict() for v in vulnabilities],indent=2)
    #data=[]

    #for v in vulnabilities:
    #    data.append({
    #        "rule_id":v.rule_id,
    #        "name":v.name,
    #        "severity":v.severity,
    #        "description":v.description,
    #        "line":v.line,
    #        "code":v.code
    #    })
    #    return json.dumps(data,indent=2)