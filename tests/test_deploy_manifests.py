"""Iteration 6 - Static validation of the OpenShift deployment artifacts.

Renders deploy/kustomize with `oc kustomize` / `kubectl kustomize` (falls back to
loading the listed resources with PyYAML) and checks OpenShift rules from
CLAUDE.md: non-root + arbitrary UID, unprivileged ports, probes, single backend
replica, TLS route, and no real credentials anywhere under deploy/.

Run with:  make test-deploy
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KUSTOMIZE_DIR = PROJECT_ROOT / "deploy" / "kustomize"
CONTAINERFILES = {
    "backend": PROJECT_ROOT / "deploy" / "Containerfile.backend",
    "ui": PROJECT_ROOT / "deploy" / "Containerfile.ui",
}


def _render() -> list[dict]:
    """Render the kustomization; fall back to raw resources if no CLI is installed."""
    for cli in ("oc", "kubectl"):
        if shutil.which(cli):
            out = subprocess.run([cli, "kustomize", str(KUSTOMIZE_DIR)],
                                 check=True, capture_output=True, text=True).stdout
            return [d for d in yaml.safe_load_all(out) if d]
    kustomization = yaml.safe_load((KUSTOMIZE_DIR / "kustomization.yaml").read_text())
    docs = []
    for res in kustomization["resources"]:
        docs += [d for d in yaml.safe_load_all((KUSTOMIZE_DIR / res).read_text()) if d]
    return docs


@pytest.fixture(scope="module")
def docs() -> list[dict]:
    return _render()


def _get(docs, kind, name):
    return next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)


def test_render_contains_expected_objects(docs):
    found = {(d["kind"], d["metadata"]["name"]) for d in docs}
    assert found == {
        ("ServiceAccount", "eng-agent-sa"), ("ServiceAccount", "hr-agent-sa"),
        ("Deployment", "agent-backend"), ("Service", "agent-backend"),
        ("Deployment", "agent-ui"), ("Service", "agent-ui"), ("Route", "agent-ui"),
    }
    for d in docs:
        assert d.get("apiVersion") and d["metadata"].get("name")


@pytest.mark.parametrize("name,port", [("agent-backend", 8080), ("agent-ui", 8501)])
def test_deployments_are_openshift_compatible(docs, name, port):
    dep = _get(docs, "Deployment", name)
    pod = dep["spec"]["template"]["spec"]
    labels = dep["spec"]["template"]["metadata"]["labels"]
    assert dep["spec"]["selector"]["matchLabels"].items() <= labels.items()
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert "runAsUser" not in pod["securityContext"]  # let OpenShift assign the UID
    for c in pod["containers"]:
        assert "runAsUser" not in c.get("securityContext", {})
        assert c["securityContext"]["allowPrivilegeEscalation"] is False
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert [p["containerPort"] for p in c["ports"]] == [port]
        assert c["resources"]["requests"] and c["resources"]["limits"]
        assert c["readinessProbe"] and c["livenessProbe"]


def test_backend_specifics(docs):
    dep = _get(docs, "Deployment", "agent-backend")
    assert dep["spec"]["replicas"] == 1  # in-memory HITL state
    pod = dep["spec"]["template"]["spec"]
    c = pod["containers"][0]
    for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
        assert c[probe]["httpGet"]["path"] == "/health"
    assert {"secretRef": {"name": "llm-endpoint"}} in c["envFrom"]
    env = {e["name"]: e.get("value") for e in c["env"]}
    assert env["CHROMA_PERSIST_DIR"].startswith("/data")
    mount = next(m for m in c["volumeMounts"] if m["mountPath"] == "/data")
    vol = next(v for v in pod["volumes"] if v["name"] == mount["name"])
    assert "emptyDir" in vol


def test_ui_specifics(docs):
    c = _get(docs, "Deployment", "agent-ui")["spec"]["template"]["spec"]["containers"][0]
    env = {e["name"]: e.get("value") for e in c["env"]}
    assert env["BACKEND_URL"] == "http://agent-backend:8080"
    assert env["SECURITY_LEVEL_LOCKED"] == "false"


@pytest.mark.parametrize("name", ["agent-backend", "agent-ui"])
def test_services_target_their_pods(docs, name):
    svc = _get(docs, "Service", name)
    dep = _get(docs, "Deployment", name)
    pod_labels = dep["spec"]["template"]["metadata"]["labels"]
    assert svc["spec"]["selector"].items() <= pod_labels.items()
    port_names = {p["name"] for c in dep["spec"]["template"]["spec"]["containers"]
                  for p in c["ports"]}
    assert all(p["targetPort"] in port_names for p in svc["spec"]["ports"])


def test_route_is_tls_edge(docs):
    route = _get(docs, "Route", "agent-ui")
    assert route["spec"]["to"]["name"] == "agent-ui"
    assert route["spec"]["tls"]["termination"] == "edge"
    assert route["spec"]["tls"]["insecureEdgeTerminationPolicy"] == "Redirect"


def test_secret_template_and_gitignore():
    kustomization = yaml.safe_load((KUSTOMIZE_DIR / "kustomization.yaml").read_text())
    assert "secret.yaml" not in kustomization["resources"]
    secret = yaml.safe_load((KUSTOMIZE_DIR / "secret.example.yaml").read_text())
    assert secret["metadata"]["name"] == "llm-endpoint"
    assert set(secret["stringData"]) == {"OPENAI_BASE_URL", "OPENAI_API_KEY", "MODEL_NAME"}
    assert all("<" in v for v in secret["stringData"].values())  # placeholders only
    assert "deploy/kustomize/secret.yaml" in (PROJECT_ROOT / ".gitignore").read_text()


def test_no_real_credentials_under_deploy():
    """Values from the local .env must never be copied into deployment files."""
    env_file = PROJECT_ROOT / ".env"
    if not env_file.exists():
        pytest.skip("no local .env to compare against")
    secrets = [v for k, v in dotenv_values(env_file).items()
               if k in ("OPENAI_API_KEY", "OPENAI_BASE_URL") and v and len(v) > 8]
    for path in (PROJECT_ROOT / "deploy").rglob("*"):
        if path.is_file() and path.name != "secret.yaml":
            text = path.read_text(errors="ignore")
            assert not any(s in text for s in secrets), f"credential found in {path}"


@pytest.mark.parametrize("name,port", [("backend", 8080), ("ui", 8501)])
def test_containerfiles_are_openshift_compatible(name, port):
    text = CONTAINERFILES[name].read_text()
    users = re.findall(r"^USER\s+(\S+)", text, re.MULTILINE)
    assert users and users[-1] not in ("0", "root")  # final user is non-root
    assert re.search(r"chgrp -R 0 /app", text) and "chmod -R g=u /app" in text
    assert re.search(rf"^EXPOSE\s+{port}\b", text, re.MULTILINE)
    assert "OPENAI_API_KEY" not in text  # credentials come from the Secret at runtime


def test_backend_image_bakes_embedding_model():
    text = CONTAINERFILES["backend"].read_text()
    assert "from sentence_transformers import SentenceTransformer" in text
    assert "HF_HUB_OFFLINE=1" in text
    assert "seed_db.py" in text and "--port 8080" in text
