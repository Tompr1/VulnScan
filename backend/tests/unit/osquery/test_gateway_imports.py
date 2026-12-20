"""
La passerelle des agents tourne à part, exposée aux appareils des clients :
elle ne charge rien de la plateforme qui donne accès à autre chose que ses
tables (clé de chiffrement, Redis et ses tâches, API, scanners, IA…).
"""
import json
import os
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[3]

INTERDITS = (
    "app.main", "app.api", "app.core.crypto", "app.core.auth", "app.core.job_queue", "app.scanner", "app.scan_jobs",
    "app.activity", "app.access", "app.ai", "app.inventory", "app.identity", "app.probes", "app.graph",
    "redis", "rq", "neo4j", "paramiko",
)


def test_la_passerelle_ne_charge_aucun_module_de_la_plateforme_hors_de_son_perimetre():
    script = "import json, sys; import app.osquery.gateway_app; print(json.dumps(sorted(sys.modules)))"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

    sortie = subprocess.run([sys.executable, "-c", script], cwd=BACKEND, env=env, capture_output=True, text=True, check=True)
    modules = json.loads(sortie.stdout.strip().splitlines()[-1])

    charges = [m for m in modules if any(m == interdit or m.startswith(interdit + ".") for interdit in INTERDITS)]
    assert charges == []
