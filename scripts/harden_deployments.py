"""One-shot patcher: harden every Deployment in k8s/deployments.yaml.

Adds the four controls that were deferred in the 2026-11-24 security audit
(section 1a, "Deferred, with reasons"):

- Pod securityContext.seccompProfile = RuntimeDefault
- Pod automountServiceAccountToken: false
- Container securityContext.readOnlyRootFilesystem: true
- emptyDir volume mounted at /tmp (plus .next/cache for the frontend) so the
  read-only root FS does not break Python bytecode, Next.js caches, or any
  library that touches /tmp.

The script preserves the hand-written structure and comments by patching the
YAML text line-by-line against stable anchors; the alternative (yaml.safe_dump)
would strip the "INTERNAL_API_KEY" comment in the security-service deployment.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATH = ROOT / "k8s" / "deployments.yaml"

POD_SEC_CTX_OLD = (
    "      securityContext:\n"
    "        runAsNonRoot: true\n"
    "        runAsUser: 1001\n"
    "        fsGroup: 1001\n"
    "      containers:\n"
)
POD_SEC_CTX_NEW = (
    "      securityContext:\n"
    "        runAsNonRoot: true\n"
    "        runAsUser: 1001\n"
    "        fsGroup: 1001\n"
    "        seccompProfile:\n"
    "          type: RuntimeDefault\n"
    "      automountServiceAccountToken: false\n"
    "      containers:\n"
)

CONTAINER_SEC_CTX_OLD = (
    "        securityContext:\n"
    "          allowPrivilegeEscalation: false\n"
    "          capabilities:\n"
    "            drop: [\"ALL\"]\n"
)
CONTAINER_SEC_CTX_NEW = (
    "        securityContext:\n"
    "          allowPrivilegeEscalation: false\n"
    "          readOnlyRootFilesystem: true\n"
    "          capabilities:\n"
    "            drop: [\"ALL\"]\n"
)

TMP_VOLUME_MOUNT = (
    "        volumeMounts:\n"
    "        - name: tmp\n"
    "          mountPath: /tmp\n"
)
TMP_VOLUMES = (
    "      volumes:\n"
    "      - name: tmp\n"
    "        emptyDir:\n"
    "          sizeLimit: 128Mi\n"
)
FRONTEND_VOLUME_MOUNT = (
    "        volumeMounts:\n"
    "        - name: tmp\n"
    "          mountPath: /tmp\n"
    "        - name: next-cache\n"
    "          mountPath: /app/.next/cache\n"
)
FRONTEND_VOLUMES = (
    "      volumes:\n"
    "      - name: tmp\n"
    "        emptyDir:\n"
    "          sizeLimit: 128Mi\n"
    "      - name: next-cache\n"
    "        emptyDir:\n"
    "          sizeLimit: 256Mi\n"
)


def patch(text: str) -> str:
    original = text

    # Pod-level hardening is identical across every Deployment.
    count_pod = text.count(POD_SEC_CTX_OLD)
    text = text.replace(POD_SEC_CTX_OLD, POD_SEC_CTX_NEW)

    # Container-level hardening is identical too; readOnlyRootFS is additive.
    count_ctr = text.count(CONTAINER_SEC_CTX_OLD)
    text = text.replace(CONTAINER_SEC_CTX_OLD, CONTAINER_SEC_CTX_NEW)

    # Insert volumeMounts right after the readinessProbe block of each app
    # container. Every deployment uses "periodSeconds: 10\n" as the last line
    # of its readinessProbe, immediately preceding either envFrom or env.
    # We only patch app containers (not the pod-level), so the 10-space indent
    # anchor is reliable.
    probe_tail = "          periodSeconds: 10\n"
    # Each Deployment has exactly two "periodSeconds: 10" lines (liveness,
    # readiness). The *second* one is the end of readinessProbe; the *first*
    # has a "readinessProbe:" line a few lines after it. We walk the text and
    # only patch after a readinessProbe-tail match.
    patched = []
    i = 0
    volume_mounts_inserted = 0
    for match in re.finditer(r"      containers:\n", text):
        pass  # just to let me see the structure

    # Simpler and reliable: split on deployment boundaries.
    docs = text.split("\n---\n")
    out_docs: list[str] = []
    volumes_inserted = 0
    for doc in docs:
        if "kind: Deployment" not in doc:
            out_docs.append(doc)
            continue

        name_match = re.search(r"metadata:\n  name: ([\w-]+)", doc)
        name = name_match.group(1) if name_match else "?"
        is_frontend = name == "frontend"

        # Find the readinessProbe for the single app container (the one whose
        # securityContext we just patched above — i.e. the container that now
        # contains "readOnlyRootFilesystem: true").
        # Insert volumeMounts right after its readinessProbe block.
        # Pattern: the first "periodSeconds: 10\n" that comes AFTER
        # "readinessProbe:" in the container block.
        mount_block = FRONTEND_VOLUME_MOUNT if is_frontend else TMP_VOLUME_MOUNT

        # Locate the readinessProbe ending. There is exactly one
        # readinessProbe per app container and it ends with
        #   "          periodSeconds: 10\n".
        # We insert mount_block immediately after it.
        rprobe_pat = re.compile(
            r"(        readinessProbe:\n"
            r"          httpGet:\n"
            r"            path: [^\n]+\n"
            r"            port: \d+\n"
            r"          initialDelaySeconds: \d+\n"
            r"          periodSeconds: 10\n)"
        )
        new_doc, n_mounts = rprobe_pat.subn(r"\1" + mount_block, doc, count=1)
        if n_mounts != 1:
            sys.stderr.write(
                f"warning: readinessProbe anchor not matched for Deployment/{name}\n"
            )
            out_docs.append(doc)
            continue

        # Add pod-level volumes: block at end of pod spec. The last line of
        # each pod spec is either the configMapRef entry (common case) or a
        # secretKeyRef block for an overriding env. We append the volumes
        # block at the end of the doc so that it falls at pod-spec indent (6
        # spaces) — the final content of each Deployment doc is always at
        # that depth because envFrom / env are at 8 spaces.
        # Rather than guess where to put it, we rely on the fact that the end
        # of each doc is the end of the pod spec: just append volumes at the
        # pod-spec indent, after a trailing newline, before the "---".
        volumes_block = FRONTEND_VOLUMES if is_frontend else TMP_VOLUMES
        if not new_doc.endswith("\n"):
            new_doc += "\n"
        new_doc += volumes_block
        volumes_inserted += 1
        out_docs.append(new_doc)

    text = "\n---\n".join(out_docs)

    print(f"pod-level securityContext patched: {count_pod}")
    print(f"container-level securityContext patched: {count_ctr}")
    print(f"volume blocks inserted: {volumes_inserted}")

    assert text != original, "no changes applied"
    return text


def main() -> None:
    original = PATH.read_text(encoding="utf-8")
    patched = patch(original)
    PATH.write_text(patched, encoding="utf-8")
    print(f"wrote {PATH}")


if __name__ == "__main__":
    main()
