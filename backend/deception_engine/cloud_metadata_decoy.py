"""
Cloud metadata and cluster API decoys.

One implementation serves both the emulated curl and the real HTTP route /latest/..., so a
visitor sees the same answers whichever way the metadata service is reached:

  * EC2 instance metadata, version 2 (PUT token with a TTL, then GET with that token) and,
    like the AWS default, also version 1 (GET without a token)
  * the API server at https://kubernetes.default.svc for the mounted service account
"""
import hashlib
import json
from typing import Any, Dict, Optional, Tuple

from .vst_state_tree import VSTStateTree

Answer = Tuple[int, Dict[str, str], str]
NOT_FOUND = ('<?xml version="1.0" encoding="iso-8859-1"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n\t"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
             '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">\n <head>\n  <title>{0}</title>\n </head>\n <body>\n  <h1>{0}</h1>\n </body>\n</html>\n')


class CloudMetadataDecoy:
    """Instance metadata service of one emulated machine."""

    def __init__(self, state_tree: VSTStateTree):
        self.state_tree = state_tree
        self.tokens: Dict[str, float] = state_tree.extra.setdefault("imds_tokens", {})
        self.tree = self._tree()

    def _tree(self) -> Dict[str, Any]:
        v, p = self.state_tree, self.state_tree.profile
        meta = v.cloud_metadata
        public_name = f"ec2-{p.public_ip.replace('.', '-')}.compute-1.amazonaws.com"
        role = {"Code": "Success", "LastUpdated": meta["iam_credentials"]["LastUpdated"], "InstanceProfileArn": f"arn:aws:iam::{p.account_id}:instance-profile/{p.iam_role}", "InstanceProfileId": "AIPA" + p.base32("profile", 17)}
        vpc = {"device-number": "0", "interface-id": "eni-0" + p.hex("eni", 16), "local-hostname": f"{p.hostname}.ec2.internal", "local-ipv4s": p.local_ip, "mac": p.mac, "owner-id": p.account_id, "public-hostname": public_name, "public-ipv4s": p.public_ip,
               "security-group-ids": "sg-0" + p.hex("sg", 16), "security-groups": "eks-worker-nodes", "subnet-id": "subnet-0" + p.hex("subnet", 16), "subnet-ipv4-cidr-block": "172.31.16.0/20", "vpc-id": "vpc-0" + p.hex("vpc", 16), "vpc-ipv4-cidr-block": "172.31.0.0/16"}
        return {
            "meta-data": {
                "ami-id": p.ami_id, "ami-launch-index": "0", "ami-manifest-path": "(unknown)", "block-device-mapping": {"ami": "/dev/sda1", "root": "/dev/sda1"}, "events": {"maintenance": {"history": "[]", "scheduled": "[]"}},
                "hostname": f"{p.hostname}.ec2.internal", "iam": {"info": json.dumps(role, indent=2), "security-credentials": {p.iam_role: json.dumps(meta["iam_credentials"], indent=2)}},
                "identity-credentials": {"ec2": {"info": json.dumps({"Code": "Success", "AccountId": p.account_id}, indent=2)}}, "instance-action": "none", "instance-id": p.instance_id, "instance-life-cycle": "on-demand", "instance-type": p.instance_type,
                "local-hostname": f"{p.hostname}.ec2.internal", "local-ipv4": p.local_ip, "mac": p.mac, "metrics": {"vhostmd": '<?xml version="1.0" encoding="UTF-8"?>'}, "network": {"interfaces": {"macs": {p.mac: vpc}}},
                "placement": {"availability-zone": p.zone, "availability-zone-id": "use1-az4", "region": p.region}, "profile": "default-hvm", "public-hostname": public_name, "public-ipv4": p.public_ip,
                "public-keys": {"0": {"openssh-key": f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{p.base62('pub', 43)} prod-eks-key"}}, "reservation-id": "r-0" + p.hex("reservation", 16), "security-groups": "eks-worker-nodes", "services": {"domain": "amazonaws.com", "partition": "aws"}},
            "dynamic": {"instance-identity": {"document": json.dumps({"accountId": p.account_id, "architecture": "x86_64", "availabilityZone": p.zone, "billingProducts": None, "devpayProductCodes": None, "imageId": p.ami_id, "instanceId": p.instance_id, "instanceType": p.instance_type,
                                                                       "kernelId": None, "marketplaceProductCodes": None, "pendingTime": meta["iam_credentials"]["LastUpdated"], "privateIp": p.local_ip, "ramdiskId": None, "region": p.region, "version": "2017-09-30"}, indent=2),
                                             "signature": p.base62("signature", 172)}},
            "user-data": f"#!/bin/bash\nset -o xtrace\n/etc/eks/bootstrap.sh {p.cluster} --kubelet-extra-args '--node-labels=role=worker,env=production'\n"}

    def handle_imds_request(self, method: str, path: str, headers: Optional[Dict[str, str]] = None) -> Answer:
        """Answers one request to 169.254.169.254: (status, response headers, body)."""
        sent = {k.lower(): v for k, v in (headers or {}).items()}
        plain = {"Content-Type": "text/plain", "Server": "EC2ws"}
        parts = [p for p in path.split("?")[0].split("/") if p]
        now = self.state_tree.now()
        if method.upper() == "PUT":
            if parts[1:] != ["api", "token"]:
                return 405, plain, NOT_FOUND.format("405 - Method Not Allowed")
            ttl = sent.get("x-aws-ec2-metadata-token-ttl-seconds", "")
            if not ttl.isdigit() or not 1 <= int(ttl) <= 21600 or "x-forwarded-for" in sent:
                return (403 if "x-forwarded-for" in sent else 400), plain, NOT_FOUND.format("403 - Forbidden" if "x-forwarded-for" in sent else "400 - Bad Request")
            seed = hashlib.sha256(f"{self.state_tree.session_id}|{now}|{len(self.tokens)}".encode()).hexdigest()
            token = "AQAEA" + self.state_tree.profile.base62("imds" + seed, 49) + "=="
            if len(self.tokens) < 1000:
                self.tokens[token] = now + int(ttl)
            return 200, {**plain, "X-Aws-Ec2-Metadata-Token-Ttl-Seconds": ttl}, token
        if method.upper() not in ("GET", "HEAD"):
            return 405, plain, NOT_FOUND.format("405 - Method Not Allowed")
        token = sent.get("x-aws-ec2-metadata-token")
        if token is not None and self.tokens.get(token, 0) < now:
            return 401, plain, NOT_FOUND.format("401 - Unauthorized")
        if not parts:
            return 200, plain, "1.0\n2016-09-02\n2018-09-24\n2019-10-01\n2021-07-15\nlatest"
        node: Any = self.tree
        if len(parts) == 1:
            return 200, plain, "dynamic\nmeta-data\nuser-data"
        for part in parts[1:]:
            if not isinstance(node, dict) or part not in node:
                return 404, plain, NOT_FOUND.format("404 - Not Found")
            node = node[part]
        if isinstance(node, dict):
            leaf = parts[-1] == "public-keys"
            return 200, plain, "\n".join(f"{k}=prod-eks-key" if leaf else k + ("/" if isinstance(x, dict) else "") for k, x in sorted(node.items()))
        return 200, plain, node


class KubernetesApiDecoy:
    """The cluster API as seen with the token that is mounted into this machine."""

    def __init__(self, state_tree: VSTStateTree):
        self.state_tree = state_tree

    @staticmethod
    def _status(code: int, reason: str, message: str) -> str:
        return json.dumps({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message, "reason": reason, "code": code}, indent=2) + "\n"

    def handle(self, method: str, path: str, headers: Dict[str, str]) -> Answer:
        kind = {"Content-Type": "application/json", "Audit-Id": self.state_tree.profile.hex("audit", 32)}
        path = path.split("?")[0].rstrip("/") or "/"
        if path == "/version":
            return 200, kind, json.dumps({"major": "1", "minor": "29+", "gitVersion": "v1.29.9-eks-ce1d5eb", "gitTreeState": "clean", "goVersion": "go1.22.6", "compiler": "gc", "platform": "linux/amd64"}, indent=2) + "\n"
        if path in ("/healthz", "/livez", "/readyz"):
            return 200, {"Content-Type": "text/plain"}, "ok"
        bearer = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        token = bearer.partition(" ")[2].strip()
        mine = self.state_tree._file_text("/run/secrets/kubernetes.io/serviceaccount/token").strip()
        if token and token != mine:
            return 401, kind, self._status(401, "Unauthorized", "Unauthorized")
        user = "system:serviceaccount:production:prod-deployer" if token else "system:anonymous"
        parts = path.strip("/").split("/")
        space = parts[parts.index("namespaces") + 1] if "namespaces" in parts and parts.index("namespaces") + 1 < len(parts) else ""
        what = parts[-1] if parts[-1] != space else "namespaces"
        verb = {"GET": "list", "POST": "create", "DELETE": "delete", "PUT": "update", "PATCH": "patch"}.get(method.upper(), "get")
        from .slow_path_templates import CLUSTER
        if token and method.upper() == "GET" and space == "production" and what in ("pods", "secrets"):
            items = [{"metadata": {"name": n, "namespace": "production"}, **({"type": t} if what == "secrets" else {"status": {"phase": "Running"}})} for n, t in CLUSTER[what]]
            return 200, kind, json.dumps({"kind": "PodList" if what == "pods" else "SecretList", "apiVersion": "v1", "metadata": {"resourceVersion": "18420311"}, "items": items}, indent=2) + "\n"
        scope = f'in the namespace "{space}"' if space and what != "namespaces" else "at the cluster scope"
        if parts[0] not in ("api", "apis"):
            return 403, kind, self._status(403, "Forbidden", f'forbidden: User "{user}" cannot {method.lower()} path "{path}"')
        return 403, kind, self._status(403, "Forbidden", f'{what} is forbidden: User "{user}" cannot {verb} resource "{what}" in API group "" {scope}')
