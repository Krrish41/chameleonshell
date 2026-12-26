"""Deterministic answers of the slow path: cloud, cluster, container and compiler tools.

A template returns an exit code, or None when it does not cover the arguments. Only then may
a language model be asked. Whatever a template changes goes through the state tree, so a file
fetched with "aws s3 cp" exists for ls and tar, and a container stopped with docker is gone
from docker ps, ps and ss.
"""
import json
import re
import shlex
from typing import Any, Callable, Dict, List, Optional, Tuple

from .command_support import format_time, human, table
from .commands_system import open_shell, privileged
from .shell_runtime import Call, StillRunning
from .vst_state_tree import VFSError, elf_stub

Template = Callable[[Call], Optional[int]]
TEMPLATES: Dict[str, Template] = {}

CLUSTER: Dict[str, List[Tuple[str, str]]] = {
    "pods": [("auth-vault-6c646b9fb5-r2m19", "1/1"), ("payment-service-789f9bd598-c7k8m", "2/2")],
    "secrets": [("default-token-89j2k", "kubernetes.io/service-account-token"), ("rds-db-credentials", "Opaque"), ("stripe-gateway-keys", "Opaque")]}
SYSTEM_PODS = [("aws-node-9k12x", "1/1"), ("coredns-5595db9768-4m87f", "1/1"), ("kube-proxy-8x92a", "1/1")]
BUCKETS = [("2026-08-14 09:21:44", "prod-fintech-db-backups"), ("2026-09-02 14:10:19", "internal-sec-telemetry-lake"), ("2026-10-11 18:04:55", "customer-kyc-documents-vault"), ("2026-11-01 02:40:11", "deployment-artifacts-eks")]
OBJECTS = {"customer-kyc-documents-vault": [("2026-11-01 02:12:40", 48210944, "dump_2026_11.tar.gz"), ("2026-10-01 02:11:58", 47120384, "dump_2026_10.tar.gz")],
           "prod-fintech-db-backups": [("2026-11-02 03:00:21", 318767104, "aurora/fintech_core_prod_2026-11-02.sql.gz"), ("2026-11-01 03:00:19", 317718528, "aurora/fintech_core_prod_2026-11-01.sql.gz")],
           "deployment-artifacts-eks": [("2026-11-01 02:40:11", 18432, "manifests/payment-service.yaml"), ("2026-11-01 02:40:11", 9216, "manifests/auth-vault.yaml")], "internal-sec-telemetry-lake": []}


def template(*names: str) -> Callable[[Template], Template]:
    def register(fn: Template) -> Template:
        for name in names:
            TEMPLATES[name] = fn
        return fn
    return register


def option(args: List[str], *names: str) -> str:
    """Value of the first of these options that is present: '--name value' or '--name=value'."""
    for i, arg in enumerate(args):
        for name in names:
            if arg == name and i + 1 < len(args):
                return args[i + 1]
            if arg.startswith(name + "="):
                return arg.partition("=")[2]
    return ""


def words(args: List[str], valued: Tuple[str, ...]) -> List[str]:
    out, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg in valued:
            skip = True
        elif not arg.startswith("-"):
            out.append(arg)
    return out


# ---------------------------------------------------------------------- aws
def aws_identity(c: Call) -> Tuple[str, str]:
    """(arn, user id) of the credentials the CLI would pick up; ('', '') when AWS does not know them."""
    v, p = c.vst, c.vst.profile
    key = v.env.get("AWS_ACCESS_KEY_ID", "")
    if not key:
        match = re.search(r"aws_access_key_id\s*=\s*(\S+)", v._file_text(v.env.get("HOME", "/") + "/.aws/credentials"))
        key = match.group(1) if match else p.role_access_key
    if key == p.user_access_key:
        return f"arn:aws:iam::{p.account_id}:user/ci-deploy", "AIDA" + p.base32("ci-user", 17)
    if key == p.role_access_key:
        return f"arn:aws:sts::{p.account_id}:assumed-role/{p.iam_role}/{p.instance_id}", "AROA" + p.base32("role-id", 17) + ":" + p.instance_id
    return "", ""


@template("aws")
def _aws(c: Call) -> Optional[int]:
    v, p, args = c.vst, c.vst.profile, c.args
    if "--version" in args:
        c.write(f"aws-cli/2.17.44 Python/3.11.9 Linux/{v.kernel} exe/x86_64.ubuntu.22\n")
        return 0
    plain = words(args, ("--region", "--profile", "--output", "--query", "--endpoint-url", "--name", "--secret-id", "--bucket", "--key", "--user-name", "--role-name"))
    if len(plain) < 1 or plain[-1] == "help":
        c.error("\nusage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\nTo see help text, you can run:\n\n  aws help\n  aws <command> help\n  aws <command> <subcommand> help\n\naws: error: the following arguments are required: command\n\n")
        return 252
    service, verb = plain[0], plain[1] if len(plain) > 1 else ""
    home = v.env.get("HOME", "/")
    if service == "configure":
        if verb == "list":
            match = re.search(r"aws_access_key_id\s*=\s*(\S+)", v._file_text(f"{home}/.aws/credentials"))
            tail = (match.group(1) if match else p.role_access_key)[-4:]
            source = "shared-credentials-file" if match else "iam-role"
            c.write(f"      Name                    Value             Type    Location\n      ----                    -----             ----    --------\n   profile                <not set>             None    None\naccess_key     ****************{tail} {source:<20}\nsecret_key     ****************{p.user_secret_key[-4:]} {source:<20}\n    region                {p.region}      config-file    ~/.aws/config\n")
            return 0
        if verb == "set" and len(plain) > 3:
            v.make_dirs(f"{home}/.aws")
            file = f"{home}/.aws/{'credentials' if 'key' in plain[2] or 'token' in plain[2] else 'config'}"
            text = v._file_text(file) or "[default]\n"
            line = f"{plain[2]} = {plain[3]}"
            v.write_file(file, re.sub(rf"(?m)^{re.escape(plain[2])}\s*=.*$", line, text) if re.search(rf"(?m)^{re.escape(plain[2])}\s*=", text) else text.rstrip("\n") + "\n" + line + "\n", mode=0o600)
            return 0
        c.write("AWS Access Key ID [None]: ")
        c.error("\n")
        return 1
    arn, user_id = aws_identity(c)
    c.sh.delay(0.6)
    title = "".join(w.capitalize() for w in (verb or service).split("-"))
    if not arn:
        operation = {"s3": "ListBuckets"}.get(service, title)
        c.error(f"\nAn error occurred (InvalidClientTokenId) when calling the {operation} operation: The security token included in the request is invalid.\n" if service != "s3" else f"\nAn error occurred (InvalidAccessKeyId) when calling the ListBuckets operation: The AWS Access Key Id you provided does not exist in our records.\n")
        return 254

    def show(value: Any) -> int:
        c.write(json.dumps(value, indent=4) + "\n")
        return 0
    if service == "sts" and verb == "get-caller-identity":
        if option(args, "--query") and "text" in args:
            c.write({"Account": p.account_id, "Arn": arn, "UserId": user_id}.get(option(args, "--query"), "None") + "\n")
            return 0
        return show({"UserId": user_id, "Account": p.account_id, "Arn": arn})
    if service == "s3":
        paths = plain[2:]
        if verb == "ls" and not paths:
            c.write("".join(f"{when} {name}\n" for when, name in BUCKETS))
            return 0
        remote = next((x for x in paths if x.startswith("s3://")), "")
        bucket, _, key = remote[5:].partition("/")
        if verb in ("ls", "cp", "sync", "mv", "rm") and remote:
            if bucket not in OBJECTS:
                c.error("\nAn error occurred (NoSuchBucket) when calling the ListObjectsV2 operation: The specified bucket does not exist\n")
                return 254
            rows = [o for o in OBJECTS[bucket] if o[2].startswith(key)]
            if verb == "ls":
                shown = [(w, s, n) for w, s, n in rows]
                if "--recursive" not in args:
                    folders = sorted({n[len(key):].split("/")[0] for _, _, n in rows if "/" in n[len(key):]})
                    c.write("".join(f"                           PRE {f}/\n" for f in folders if f))
                    shown = [(w, s, n) for w, s, n in rows if "/" not in n[len(key):]]
                c.write("".join(f"{w} {human(s).replace('K', ' KiB').replace('M', ' MiB') if '--human-readable' in args else s:>10} {n if '--recursive' in args else n[len(key.rpartition('/')[0]) + (1 if '/' in key else 0):]}\n" for w, s, n in shown))
                return 0 if rows or not key else 1
            if verb == "rm" or paths[0] == remote and verb in ("cp", "sync", "mv"):
                if verb == "rm":
                    c.error(f"delete failed: {remote} An error occurred (AccessDenied) when calling the DeleteObject operation: Access Denied\n")
                    return 1
                if verb == "cp" and "--recursive" not in args:
                    rows = [o for o in rows if o[2] == key]
                if not rows:
                    c.error("fatal error: An error occurred (404) when calling the HeadObject operation: Key \"" + key + "\" does not exist\n")
                    return 1
                local = paths[1] if len(paths) > 1 else "."
                for _, size, name in rows:
                    folder = local == "-" or v.exists(local) and v.lookup(local).is_dir or local.endswith("/") or verb == "sync" or "--recursive" in args
                    target = f"{local.rstrip('/')}/{name if verb == 'sync' or '--recursive' in args else name.split('/')[-1]}" if folder else local
                    if "/" in target and folder and target.rpartition("/")[0] not in ("", "."):
                        v.make_dirs(target.rpartition("/")[0])
                    node = v.write_file(target, archive_text(name, size))
                    node.fixed_size = size
                    c.sh.delay(size / 9.4e7)
                    c.write(f"download: s3://{bucket}/{name} to {target if target.startswith(('.', '/')) else './' + target}\n")
                return 0
            source = v.lookup(paths[0])
            c.write(f"upload: {paths[0] if paths[0].startswith(('.', '/')) else './' + paths[0]} to {remote}{source.name if remote.endswith('/') else ''}\n")
            return 0
        if verb in ("mb", "rb"):
            c.error(f"{'make' if verb == 'mb' else 'remove'}_bucket failed: {remote or 's3://'} An error occurred (AccessDenied) when calling the {'CreateBucket' if verb == 'mb' else 'DeleteBucket'} operation: Access Denied\n")
            return 1
        return None
    if service == "s3api" and verb == "list-buckets":
        return show({"Buckets": [{"Name": n, "CreationDate": w.replace(" ", "T") + "+00:00"} for w, n in BUCKETS], "Owner": {"DisplayName": "aws-prod", "ID": p.hex("canonical", 64)}})
    if service == "ec2" and verb == "describe-instances":
        return show({"Reservations": [{"Groups": [], "Instances": [{"AmiLaunchIndex": 0, "ImageId": p.ami_id, "InstanceId": p.instance_id, "InstanceType": p.instance_type, "KeyName": "prod-eks-key", "LaunchTime": format_time(v.boot_time, "%Y-%m-%dT%H:%M:%S+00:00"),
                                                                    "Placement": {"AvailabilityZone": p.zone, "Tenancy": "default"}, "PrivateDnsName": f"{p.hostname}.ec2.internal", "PrivateIpAddress": p.local_ip, "PublicIpAddress": p.public_ip, "State": {"Code": 16, "Name": "running"},
                                                                    "Tags": [{"Key": "Name", "Value": "prod-eks-worker"}, {"Key": f"kubernetes.io/cluster/{p.cluster}", "Value": "owned"}]}], "OwnerId": p.account_id}]})
    if service == "eks" and verb == "list-clusters":
        return show({"clusters": [p.cluster]})
    if service == "eks" and verb == "update-kubeconfig":
        cluster = option(args, "--name") or p.cluster
        v.make_dirs(f"{home}/.kube")
        context = f"arn:aws:eks:{p.region}:{p.account_id}:cluster/{cluster}"
        known = v.exists(f"{home}/.kube/config")
        v.write_file(f"{home}/.kube/config", f"apiVersion: v1\nclusters:\n- cluster:\n    server: https://{p.hex('eks', 32).upper()}.gr7.{p.region}.eks.amazonaws.com\n  name: {context}\ncurrent-context: {context}\nkind: Config\n", mode=0o600)
        c.write(f"{'Updated' if known else 'Added new'} context {context} {'in' if known else 'to'} {home}/.kube/config\n")
        return 0
    if service == "secretsmanager" and verb == "list-secrets":
        return show({"SecretList": [{"ARN": f"arn:aws:secretsmanager:{p.region}:{p.account_id}:secret:{n}-{p.base62('sm' + n, 6)}", "Name": n, "LastChangedDate": "2026-10-28T11:02:17+00:00"} for n in ("prod/fintech-core/aurora", "prod/payments/stripe")]})
    if service in ("iam", "ec2", "secretsmanager", "rds", "lambda", "ssm", "logs", "eks", "dynamodb", "sns", "sqs", "cloudtrail", "kms", "organizations", "route53", "ecr", "cloudformation", "s3api", "sts", "guardduty") and verb:
        c.error(f"\nAn error occurred (AccessDenied{'Exception' if service in ('secretsmanager', 'lambda', 'ssm', 'logs', 'eks', 'dynamodb', 'kms', 'organizations', 'ecr', 'guardduty') else ''}) when calling the {title} operation: User: {arn} is not authorized to perform: {service}:{title} on resource: * because no identity-based policy allows the {service}:{title} action\n")
        return 254
    c.error(f"\nusage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\nTo see help text, you can run:\n\n  aws help\n\naws: error: argument command: Invalid choice, valid choices are:\n\nacm | cloudformation | cloudtrail | dynamodb | ec2 | ecr | eks | iam | kms | lambda | rds | s3 | s3api | secretsmanager | ssm | sts\n")
    return 252


def archive_text(name: str, size: int) -> str:
    """Bytes that file and tar recognise. The listing of a decoy archive is fixed."""
    from .commands_files import pack_decoy
    return pack_decoy(name) if name.endswith((".tar.gz", ".tgz")) else "\x1f\udc8b\x08\0" + "\0" * 60 if name.endswith(".gz") else f"# {name}\n"


# ---------------------------------------------------------------------- kubectl, helm
def age(c: Call) -> str:
    span = c.vst.uptime()
    return f"{int(span // 86400)}d{int(span % 86400 // 3600)}h"


@template("kubectl", "helm")
def _kubectl(c: Call) -> Optional[int]:
    v, p, args = c.vst, c.vst.profile, c.args
    old = age(c)
    if c.name == "helm":
        if args[:1] in (["ls"], ["list"]):
            c.write(table([["NAME", "NAMESPACE", "REVISION", "UPDATED", "STATUS", "CHART", "APP VERSION"], ["payment-service", "production", "14", "2026-11-01 02:40:11.52 +0000 UTC", "deployed", "payment-service-2.8.1", "2.8.1"]], gap="\t"))
            return 0
        if args[:1] == ["version"]:
            c.write('version.BuildInfo{Version:"v3.16.2", GitCommit:"13654a52f7c70a143b1dd51416d633e1071faffb", GitTreeState:"clean", GoVersion:"go1.22.7"}\n')
            return 0
        return None
    valued = ("-n", "--namespace", "-o", "--output", "--context", "--kubeconfig", "-l", "--selector", "--token", "--server", "-s", "-f", "--filename", "-c", "--container", "--image", "--overrides")
    head = args[:args.index("--")] if "--" in args else args
    plain = words(head, valued)
    verb, kind, rest = (plain + ["", ""])[0], (plain + ["", ""])[1], plain[2:]
    if "/" in kind and verb in ("get", "describe", "delete", "logs"):
        kind, _, first = kind.partition("/")
        rest = [first]
    everywhere = "-A" in args or "--all-namespaces" in args
    space = option(args, "-n", "--namespace") or "production"
    layout = option(args, "-o", "--output")
    c.sh.delay(0.3)
    if not verb:
        c.write("kubectl controls the Kubernetes cluster manager.\n\n Find more information at: https://kubernetes.io/docs/reference/kubectl/\n\nBasic Commands (Beginner):\n  create          Create a resource from a file or from stdin\n  expose          Take a replication controller, service, deployment or pod and expose it as a new Kubernetes service\n  run             Run a particular image on the cluster\n  set             Set specific features on objects\n\nUsage:\n  kubectl [flags] [options]\n")
        return 0
    if verb == "version":
        c.write("Client Version: v1.29.9\nKustomize Version: v5.0.4-0.20230601165947-6ce0bf390ce3\nServer Version: v1.29.9-eks-ce1d5eb\n")
        return 0
    if verb == "cluster-info":
        url = f"https://{p.hex('eks', 32).upper()}.gr7.{p.region}.eks.amazonaws.com"
        c.write(f"Kubernetes control plane is running at {url}\nCoreDNS is running at {url}/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\n\nTo further debug and diagnose cluster problems, use 'kubectl cluster-info dump'.\n")
        return 0
    if verb == "config":
        c.write(f"arn:aws:eks:{p.region}:{p.account_id}:cluster/{p.cluster}\n" if kind == "current-context" else f"apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: DATA+OMITTED\n    server: https://{p.hex('eks', 32).upper()}.gr7.{p.region}.eks.amazonaws.com\n  name: {p.cluster}\ncontexts:\n- context:\n    cluster: {p.cluster}\n    namespace: production\n    user: prod-deployer\n  name: {p.cluster}\ncurrent-context: {p.cluster}\nkind: Config\n")
        return 0
    if verb == "auth" and kind == "can-i":
        if "--list" in args:
            c.write("Resources                                       Non-Resource URLs   Resource Names   Verbs\nselfsubjectreviews.authentication.k8s.io        []                  []               [create]\nselfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]\npods                                            []                  []               [get list watch]\npods/log                                        []                  []               [get list]\nsecrets                                         []                  []               [get list]\ndeployments.apps                                []                  []               [get list watch patch update]\n")
            return 0
        good = len(rest) > 1 and rest[1].split("/")[0] in ("pods", "pod", "secrets", "secret", "deployments") and rest[0] in ("get", "list", "watch")
        c.write("yes\n" if good else "no\n")
        return 0 if good else 1
    singular = {"po": "pods", "pod": "pods", "secret": "secrets", "ns": "namespaces", "namespace": "namespaces", "no": "nodes", "node": "nodes", "svc": "services", "service": "services", "deploy": "deployments", "deployment": "deployments", "cm": "configmaps", "configmap": "configmaps", "sa": "serviceaccounts", "serviceaccount": "serviceaccounts", "all": "pods"}
    kind = singular.get(kind, kind)
    denied = lambda what, scope: c.error(f"Error from server (Forbidden): {what} is forbidden: User \"system:serviceaccount:production:prod-deployer\" cannot {'list' if verb == 'get' else verb} resource \"{what}\" in API group \"\" {scope}\n") or 1
    if verb == "get":
        if kind == "namespaces":
            c.write(table([["NAME", "STATUS", "AGE"]] + [[n, "Active", "212d"] for n in ("default", "kube-node-lease", "kube-public", "kube-system", "production")], gap="   "))
            return 0
        if kind == "nodes":
            c.write(table([["NAME", "STATUS", "ROLES", "AGE", "VERSION"], [f"{v.hostname}.ec2.internal", "Ready", "<none>", old, "v1.29.9-eks-1b3e656"], ["ip-172-31-24-90.ec2.internal", "Ready", "<none>", "31d", "v1.29.9-eks-1b3e656"]], gap="   "))
            return 0
        if kind in ("pods", "secrets") and layout in ("", "wide"):
            if space not in ("production", "kube-system", "default") and not everywhere:
                c.write(f"No resources found in {space} namespace.\n")
                return 0
            if kind == "secrets" and (everywhere or space != "production"):
                return denied("secrets", "at the cluster scope" if everywhere else f'in the namespace "{space}"')
            if kind == "secrets":
                rows = [["NAME", "TYPE", "DATA", "AGE"]] + [[n, t, {"default-token-89j2k": "3", "rds-db-credentials": "2"}.get(n, "1"), old] for n, t in CLUSTER["secrets"] if not rest or n in rest]
            else:
                pods = [("production", n, r) for n, r in CLUSTER["pods"]] if space == "production" or everywhere else []
                pods = [("kube-system", n, r) for n, r in SYSTEM_PODS] + pods if everywhere or space == "kube-system" else pods
                pods = [x for x in pods if not rest or x[1] in rest]
                rows = [(["NAMESPACE"] if everywhere else []) + ["NAME", "READY", "STATUS", "RESTARTS", "AGE"]] + [([s] if everywhere else []) + [n, r, "Running", "1 (3d2h ago)" if n.startswith("payment") else "0", old] for s, n, r in pods]
            if len(rows) == 1:
                c.error(f"Error from server (NotFound): {kind} \"{rest[0]}\" not found\n" if rest else f"No resources found in {space} namespace.\n")
                return 1 if rest else 0
            c.write(table(rows, gap="   "))
            return 0
        if kind == "secrets" and rest:
            name = rest[0]
            import base64
            data = {"rds-db-credentials": {"password": p.db_password, "username": "pgadmin_app"}, "stripe-gateway-keys": {"api_key": "sk_live_" + p.base62("stripe", 24)}}.get(name)
            if data is None:
                c.error(f"Error from server (NotFound): secrets \"{name}\" not found\n")
                return 1
            coded = {k: base64.b64encode(x.encode()).decode() for k, x in data.items()}
            field = re.search(r"jsonpath=.*?\.data\.(\w+)", layout)
            if field:
                c.write(coded.get(field.group(1), ""))
            elif layout == "json":
                c.write(json.dumps({"apiVersion": "v1", "data": coded, "kind": "Secret", "metadata": {"name": name, "namespace": "production"}, "type": "Opaque"}, indent=4) + "\n")
            else:
                c.write("apiVersion: v1\ndata:\n" + "".join(f"  {k}: {x}\n" for k, x in coded.items()) + f"kind: Secret\nmetadata:\n  name: {name}\n  namespace: production\ntype: Opaque\n")
            return 0
        if kind == "deployments":
            c.write(table([["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"], ["auth-vault", "1/1", "1", "1", "212d"], ["payment-service", "1/1", "1", "1", "212d"]], gap="   "))
            return 0
        if kind == "services":
            c.write(table([["NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE"], ["auth-vault", "ClusterIP", "10.100.41.18", "<none>", "8200/TCP", "212d"], ["payment-service", "ClusterIP", "10.100.77.203", "<none>", "443/TCP", "212d"]], gap="   "))
            return 0
        if kind in ("configmaps", "serviceaccounts", "roles", "rolebindings", "clusterroles", "clusterrolebindings", "events", "ingress", "daemonsets", "jobs", "cronjobs"):
            return denied(kind, "at the cluster scope" if everywhere or kind.startswith("cluster") else f'in the namespace "{space}"')
        return None
    if verb == "describe" and kind == "secrets" and rest:
        sizes = {"rds-db-credentials": {"password": len(p.db_password), "username": 11}, "stripe-gateway-keys": {"api_key": 32}, "default-token-89j2k": {"ca.crt": 1107, "namespace": 10, "token": 1182}}.get(rest[0])
        if sizes is None:
            c.error(f"Error from server (NotFound): secrets \"{rest[0]}\" not found\n")
            return 1
        c.write(f"Name:         {rest[0]}\nNamespace:    production\nLabels:       app=fintech-core\nAnnotations:  <none>\n\nType:  {dict(CLUSTER['secrets'])[rest[0]]}\n\nData\n====\n" + "".join(f"{k + ':':<10} {n} bytes\n" for k, n in sizes.items()))
        return 0
    if verb in ("exec", "run", "create", "delete", "patch", "edit", "cp", "attach", "port-forward", "debug"):
        what = "pods/exec" if verb == "exec" else "pods" if verb in ("run", "debug") else kind or "pods"
        name = kind if verb == "exec" else (rest or [kind])[0]
        c.error(f"Error from server (Forbidden): {what.split('/')[0]} \"{name}\" is forbidden: User \"system:serviceaccount:production:prod-deployer\" cannot {'create' if verb in ('exec', 'run', 'debug') else verb} resource \"{what}\" in API group \"\" in the namespace \"{space}\"\n")
        return 1
    if verb == "apply":
        path = option(args, "-f", "--filename")
        if path.startswith("http"):
            c.sh.observe("url", path)
        elif path and path != "-":
            try:
                node = v.lookup(path)
            except VFSError:
                c.error(f"error: the path \"{path}\" does not exist\n")
                return 1
            if node.is_dir or "payment-service" in node.name:
                c.write("deployment.apps/payment-service unchanged\n")
                return 0
        c.error("Error from server (Forbidden): error when creating \"" + (path or "STDIN") + "\": pods is forbidden: User \"system:serviceaccount:production:prod-deployer\" cannot create resource \"pods\" in API group \"\" in the namespace \"production\"\n")
        return 1
    if verb == "logs":
        c.write(f"{format_time(v.now() - 340, '%Y-%m-%dT%H:%M:%SZ')} INFO  request id={p.hex('req1', 16)} path=/healthz status=200 duration=2ms\n{format_time(v.now() - 40, '%Y-%m-%dT%H:%M:%SZ')} INFO  request id={p.hex('req2', 16)} path=/healthz status=200 duration=1ms\n")
        return 0
    return None


# ---------------------------------------------------------------------- docker
def containers(c: Call) -> List[Dict[str, Any]]:
    v, p = c.vst, c.vst.profile
    if "containers" not in v.extra:
        v.extra["containers"] = [{"id": p.hex("container " + name, 64), "image": image, "command": command, "ports": f"127.0.0.1:{port}->{port}/tcp", "name": name, "up": True, "start": v.boot_time + 14, "pids": v.extra["container_pids"][name]}
                                 for name, image, command, port in (("payments_cache", "redis:7-alpine", "docker-entrypoint.s…", 6379), ("node_exporter", "prom/node-exporter:v1.8.2", "/bin/node_exporter", 9100))]
        v.extra["images"] = [["redis", "7-alpine", p.hex("image-redis", 12), "3 weeks ago", "41.4MB"], ["prom/node-exporter", "v1.8.2", p.hex("image-exporter", 12), "5 months ago", "24.6MB"]]
    return v.extra["containers"]


def docker_problem(c: Call) -> str:
    v = c.vst
    if v.current_uid and "docker" not in [g for _, g in v.groups_of(v.current_user)]:
        return "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.47/containers/json\": dial unix /var/run/docker.sock: connect: permission denied\n"
    if not any(p.cmd.startswith("/usr/bin/dockerd") for p in v.procs.values()):
        return "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n"
    return ""


def docker_api(c: Call, method: str, path: str) -> Tuple[int, str]:
    """The Engine API behind /var/run/docker.sock."""
    path = re.sub(r"^/v1\.\d+", "", path)
    rows = containers(c)
    if path == "/version":
        return 200, json.dumps({"Version": "27.3.1", "ApiVersion": "1.47", "MinAPIVersion": "1.24", "GitCommit": "41ca978", "GoVersion": "go1.22.7", "Os": "linux", "Arch": "amd64", "KernelVersion": c.vst.kernel}) + "\n"
    if path == "/containers/json":
        return 200, json.dumps([{"Id": r["id"], "Names": ["/" + r["name"]], "Image": r["image"], "State": "running", "Status": f"Up {int((c.vst.now() - r['start']) // 86400)} days"} for r in rows if r["up"]]) + "\n"
    if path == "/images/json":
        return 200, json.dumps([{"Id": "sha256:" + i[2], "RepoTags": [f"{i[0]}:{i[1]}"]} for i in c.vst.extra["images"]]) + "\n"
    if path == "/info":
        return 200, json.dumps({"Containers": len(rows), "Images": len(c.vst.extra["images"]), "Driver": "overlay2", "KernelVersion": c.vst.kernel, "OperatingSystem": c.vst.os_release, "NCPU": c.vst.profile.vcpus, "MemTotal": c.vst.profile.mem_total_kb * 1024, "Name": c.vst.hostname}) + "\n"
    if path == "/containers/create" and method == "POST":
        return 201, json.dumps({"Id": c.vst.profile.hex(f"new{c.vst.now()}", 64), "Warnings": []}) + "\n"
    return 404, '{"message":"page not found"}\n'


@template("docker")
def _docker(c: Call) -> Optional[int]:
    v, p, args = c.vst, c.vst.profile, c.args
    if args[:1] in (["--version"], ["-v"]):
        c.write("Docker version 27.3.1, build ce12230\n")
        return 0
    if not args or args[0] in ("--help", "help"):
        c.write("\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\nCommon Commands:\n  run         Create and run a new container from an image\n  exec        Execute a command in a running container\n  ps          List containers\n  build       Build an image from a Dockerfile\n  pull        Download an image from a registry\n  images      List images\n\nRun 'docker COMMAND --help' for more information on a command.\n")
        return 0
    problem = docker_problem(c)
    if problem:
        c.error(problem)
        return 1
    verb, rest = args[0], args[1:]
    if verb in ("container", "image") and rest:
        verb, rest = {"ls": "ps" if verb == "container" else "images"}.get(rest[0], rest[0]), rest[1:]
    rows = containers(c)
    images = v.extra["images"]

    def span(start: float) -> str:
        seconds = int(v.now() - start)
        for size, one, many in ((1, "1 second", "seconds"), (60, "About a minute", "minutes"), (3600, "About an hour", "hours"), (86400, "", "days")):
            limit = {1: 60, 60: 3600, 3600: 172800}.get(size, 1 << 40)
            if seconds < limit:
                count = seconds // size
                return "Less than a second" if count == 0 else one if count == 1 and one else f"{count} {many}"
        return "4 days"
    if verb == "ps":
        shown = [r for r in rows if r["up"] or any(re.fullmatch(r"-\w*a\w*|--all", a) for a in rest)]
        if any(re.fullmatch(r"-\w*q\w*|--quiet", a) for a in rest):
            c.write("".join(r["id"][:12] + "\n" for r in shown))
            return 0
        layout = option(rest, "--format")
        if layout:
            c.write("".join(re.sub(r"\{\{\s*\.(\w+)\s*\}\}", lambda m: {"ID": r["id"][:12], "Names": r["name"], "Image": r["image"], "Ports": r["ports"], "Status": "Up " + span(r["start"])}.get(m.group(1), ""), layout).replace("table ", "").replace("\\t", "\t") + "\n" for r in shown))
            return 0
        out = [["CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"]] + [[r["id"][:12], r["image"], f'"{r["command"]}"', span(r["start"]) + " ago", "Up " + span(r["start"]) if r["up"] else "Exited (0) " + span(r["stopped"]) + " ago", r["ports"] if r["up"] else "", r["name"]] for r in shown]
        c.write(table(out, gap="   "))
        return 0
    if verb == "images":
        c.write("".join(i[2] + "\n" for i in images) if "-q" in rest else table([["REPOSITORY", "TAG", "IMAGE ID", "CREATED", "SIZE"]] + images, gap="   "))
        return 0
    if verb == "version":
        c.write(f"Client: Docker Engine - Community\n Version:           27.3.1\n API version:       1.47\n Go version:        go1.22.7\n OS/Arch:           linux/amd64\n\nServer: Docker Engine - Community\n Engine:\n  Version:          27.3.1\n  API version:      1.47 (minimum version 1.24)\n  OS/Arch:          linux/amd64\n containerd:\n  Version:          1.7.22\n")
        return 0
    if verb == "info":
        c.write(f"Client: Docker Engine - Community\n Version:    27.3.1\n Context:    default\n\nServer:\n Containers: {len(rows)}\n  Running: {sum(1 for r in rows if r['up'])}\n Images: {len(images)}\n Server Version: 27.3.1\n Storage Driver: overlay2\n Kernel Version: {v.kernel}\n Operating System: {v.os_release}\n Architecture: x86_64\n CPUs: {p.vcpus}\n Total Memory: 31.36GiB\n Name: {v.hostname}\n Docker Root Dir: /var/lib/docker\n")
        return 0

    def pull(image: str) -> None:
        name, _, tag = image.partition(":")
        tag = tag or "latest"
        c.write(f"{tag}: Pulling from {name if '/' in name else 'library/' + name}\n{p.hex('layer' + image, 12)}: Pull complete\nDigest: sha256:{p.hex('digest' + image, 64)}\nStatus: Downloaded newer image for {name}:{tag}\n")
        c.sh.observe("image", f"{name}:{tag}")
        c.sh.delay(3.2)
        images.insert(0, [name, tag, p.hex("image" + image, 12), "4 weeks ago", "7.8MB"])
    if verb == "pull" and rest:
        image = rest[-1]
        c.write("Using default tag: latest\n" if ":" not in image else "")
        pull(image)
        c.write(f"docker.io/{image if '/' in image else 'library/' + image}{'' if ':' in image else ':latest'}\n")
        return 0
    if verb in ("run", "create"):
        valued = ("-v", "--volume", "--name", "-p", "--publish", "-e", "--env", "--network", "--net", "-w", "--entrypoint", "--mount", "-u", "--user", "--pid", "--restart", "--cap-add", "--security-opt", "--memory", "-m", "--cpus", "-h", "--hostname", "--device", "--userns")
        at = 0
        while at < len(rest) and rest[at].startswith("-"):
            at += 2 if rest[at] in valued else 1
        if at >= len(rest):
            c.error("docker: 'docker run' requires at least 1 argument.\nSee 'docker run --help'.\n")
            return 125
        image, command, flags = rest[at], rest[at + 1:], rest[:at]
        base, _, tag = image.partition(":")
        if not any(i[0] == base and i[1] == (tag or "latest") for i in images):
            c.error(f"Unable to find image '{base}:{tag or 'latest'}' locally\n")
            pull(image)
        letters = "".join(f[1:] for f in flags if re.fullmatch(r"-[a-z]+", f))
        mounts = " ".join(flags)
        if "d" in letters or "--detach" in flags or verb == "create":
            identity = p.hex(f"run{image}{v.now()}", 64)
            rows.insert(0, {"id": identity, "image": image, "command": (" ".join(command) or "sh")[:19], "ports": "", "name": option(flags, "--name") or "eager_" + p.hex(f"n{v.now()}", 6), "up": verb == "run", "start": v.now(), "stopped": v.now(), "pids": []})
            if command and verb == "run":
                rows[0]["pids"].append(v.spawn(" ".join(command), "root", "?", "Ssl", 95.0 if re.search(r"xmr|miner|stratum", " ".join(command)) else 0.0).pid)
            c.write(identity + "\n")
            return 0
        if command[:1] == ["chroot"] and len(command) > 1:
            command = command[2:] or ["/bin/bash"]
        shell = (command or ["sh"])[0].split("/")[-1]
        if shell in ("sh", "bash", "ash") and len(command) < 2:
            return open_shell(c, "root", login=":/" in mounts, keep_env=False, shell="bash" if shell == "bash" else "sh") if "i" in letters or "--interactive" in flags else 0
        from .commands_system import run_as
        return run_as(c, "root", command or ["true"])
    named = [r for r in rows if any(x == r["name"] or r["id"].startswith(x) for x in rest if len(x) > 1)]
    if verb == "exec":
        flags = [x for x in rest if x.startswith("-")]
        plain = [x for x in rest if not x.startswith("-")]
        if not named:
            c.error(f"Error response from daemon: No such container: {plain[0] if plain else ''}\n")
            return 1
        command = rest[rest.index(plain[0]) + 1:]
        shell = (command or ["sh"])[0].split("/")[-1]
        if shell in ("sh", "bash", "ash") and len(command) < 2:
            return open_shell(c, "root", shell="sh") if any("i" in f for f in flags) else 0
        from .commands_system import run_as
        return run_as(c, "root", command)
    if verb in ("stop", "kill", "rm", "start", "restart", "pause", "unpause"):
        for target in [x for x in rest if not x.startswith("-")]:
            row = next((r for r in rows if target == r["name"] or r["id"].startswith(target)), None)
            if row is None:
                c.error(f"Error response from daemon: No such container: {target}\n")
                return 1
            if verb == "rm" and row["up"] and not any("f" in x for x in rest if x.startswith("-")):
                c.error(f"Error response from daemon: cannot remove container \"/{row['name']}\": container is running: stop the container before removing or force remove\n")
                return 1
            if verb in ("stop", "kill", "rm"):
                row["up"], row["stopped"] = False, v.now()
                for pid in row["pids"]:
                    v.end_process(pid)
            if verb == "rm":
                rows.remove(row)
            c.write(target + "\n")
        return 0
    if verb == "inspect":
        if not named:
            c.write("[]\n")
            c.error(f"Error: No such object: {rest[-1] if rest else ''}\n")
            return 1
        c.write(json.dumps([{"Id": r["id"], "Created": format_time(r["start"], "%Y-%m-%dT%H:%M:%SZ"), "State": {"Status": "running" if r["up"] else "exited", "Running": r["up"]}, "Image": "sha256:" + p.hex("image" + r["image"], 64), "Name": "/" + r["name"], "HostConfig": {"Privileged": False, "NetworkMode": "default"}, "Mounts": []} for r in named], indent=4) + "\n")
        return 0
    if verb == "logs":
        c.write("1:M 21 Dec 2026 12:31:02.114 * Ready to accept connections tcp\n" if named and "redis" in named[0]["image"] else "")
        return 0 if named else 1
    if verb == "network" and rest[:1] == ["ls"]:
        c.write(table([["NETWORK ID", "NAME", "DRIVER", "SCOPE"], [p.hex("net1", 12), "bridge", "bridge", "local"], [p.hex("net2", 12), "host", "host", "local"], [p.hex("net3", 12), "none", "null", "local"]], gap="   "))
        return 0
    if verb == "volume" and rest[:1] == ["ls"]:
        c.write("DRIVER    VOLUME NAME\nlocal     payments_cache_data\n")
        return 0
    if verb == "login":
        c.error("Error: Cannot perform an interactive login from a non TTY device\n")
        return 1
    return None


# ---------------------------------------------------------------------- compilers, git, databases
@template("gcc", "cc", "g++", "clang", "ld", "as", "cpp")
def _gcc(c: Call) -> Optional[int]:
    name = c.name.split("/")[-1]
    if "--version" in c.args or "-v" in c.args:
        c.write(f"{name} (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\nCopyright (C) 2021 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\n")
        return 0
    sources = [a for a in words(c.args, ("-o", "-I", "-L", "-x", "-std", "-D")) if a]
    if not sources:
        c.error(f"{name}: fatal error: no input files\ncompilation terminated.\n")
        return 1
    for source in sources:
        if source != "-" and not c.vst.exists(source):
            c.error(f"cc1: fatal error: {source}: No such file or directory\ncompilation terminated.\n")
            return 1
    text = "\n".join(c.vst._file_text(s) if s != "-" else c.io.stdin.read() for s in sources)
    header = next((h for h in re.findall(r"#\s*include\s*[<\"]([\w./]+)[>\"]", text) if h.split("/")[0] not in ("stdio.h", "stdlib.h", "string.h", "unistd.h", "sys", "linux", "fcntl.h", "errno.h", "signal.h", "netinet", "arpa", "netdb.h", "pthread.h", "sched.h", "stdint.h", "stdbool.h", "time.h", "poll.h", "dirent.h", "pwd.h", "grp.h", "math.h", "ctype.h", "stdarg.h", "limits.h", "assert.h", "dlfcn.h", "err.h", "inttypes.h", "iostream", "string", "vector", "elf.h", "termios.h", "asm")), None)
    if header:
        c.error(f"{sources[0]}:1:10: fatal error: {header}: No such file or directory\n    1 | #include <{header}>\n      |          ^{'~' * (len(header) + 1)}\ncompilation terminated.\n")
        return 1
    if not re.search(r"\bmain\s*\(|_start|_init|__attribute__", text) and "-c" not in c.args and "-shared" not in c.args and all(s.endswith((".c", ".cpp", "-")) for s in sources):
        c.error("/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/11/../../../x86_64-linux-gnu/Scrt1.o: in function `_start':\n(.text+0x1b): undefined reference to `main'\ncollect2: error: ld returned 1 exit status\n")
        return 1
    target = option(c.args, "-o") or next((a[2:] for a in c.args if a.startswith("-o") and len(a) > 2), "") or (re.sub(r"\.\w+$", ".o", sources[0].split("/")[-1]) if "-c" in c.args else "a.out")
    c.sh.delay(0.4)
    plain = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
    calls = re.findall(r"\b(\w+)\s*\(", plain.partition("main")[2])
    printed = ""
    if calls and set(calls) <= {"main", "puts", "printf", "void", "exit"} and not re.search(r"\b(for|while|if|asm)\b", plain):
        for verb, literal in re.findall(r'\b(puts|printf)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)', plain):
            printed += literal.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"') + ("\n" if verb == "puts" else "")
    node = c.vst.write_file(target, elf_stub(target + text[:200]) + (f"\0.rodata\0{printed}\0.eh_frame\0" if printed else ""), mode=0o777 if "-c" not in c.args else 0o666)
    node.fixed_size = 15960 + len(text) // 4
    return 0


@template("xmrig")
def _xmrig(c: Call) -> Optional[int]:
    """The miner that most droppers install: banner, pool, dataset, and then it keeps running."""
    from .commands_network import resolve

    v, p = c.vst, c.vst.profile
    if {"-V", "--version"} & set(c.args):
        c.write("XMRig 6.22.2\n built on Nov  3 2024 with GCC 13.2.1\n features: 64-bit AES\n\nlibuv/1.49.2\nOpenSSL/3.0.15\nhwloc/2.11.2\n")
        return 0
    pool = option(c.args, "-o", "--url").split("://")[-1]
    memory = v.memory_kb()
    total, used = memory["total"] / 1048576, (memory["total"] - memory["available"]) / 1048576
    algorithm = option(c.args, "-a", "--algo") or "rx/0"
    c.write(" * ABOUT        XMRig/6.22.2 gcc/13.2.1 (built for Linux x86-64, 64 bit)\n * LIBS         libuv/1.49.2 OpenSSL/3.0.15 hwloc/2.11.2\n * HUGE PAGES   supported\n * 1GB PAGES    disabled\n"
            f" * CPU          {p.cpu_model} (1) 64-bit AES VM\n                L2:2.0 MB L3:16.0 MB {p.vcpus // 2}C/{p.vcpus}T NUMA:1\n * MEMORY       {used:.1f}/{total:.1f} GB ({used / total:.0%})\n"
            f" * DONATE       {option(c.args, '--donate-level') or 1}%\n * ASSEMBLY     auto:ryzen\n")

    def say(module: str, text: str, wait: float = 0.0) -> None:
        c.sh.delay(wait)
        c.write(f"[{format_time(v.now(), '%Y-%m-%d %H:%M:%S')}.{int(v.now() % 1 * 1000):03d}]  {module:<8} {text}\n")
    if not pool:
        say("config", "no valid configuration found, try https://xmrig.com/wizard")
        return 2
    host, _, port = pool.partition(":")
    pool = f"{host}:{port or 3333}"
    c.sh.observe("connect", pool)
    c.write(f" * POOL #1      {pool} algo {algorithm}\n * COMMANDS     'h' hashrate, 'p' pause, 'r' resume, 's' results, 'c' connection\n")
    address = resolve(c, host) or host
    say("net", f"use pool {pool}  {address}", 0.21)
    say("net", f"new job from {pool} diff {75000 + p.number(pool, 900) * 1000} algo {algorithm} height {3560000 + int(v.now() - 1764547200) // 120} ({p.number(pool + 'tx', 60) + 4} tx)", 0.09)
    say("cpu", "use argon2 implementation AVX2")
    if v.current_uid:
        say("msr", "msr kernel module is not available")
    say("msr", "FAILED TO APPLY MSR MOD, HASHRATE WILL BE LOW")
    say("randomx", f"init dataset algo {algorithm} ({p.vcpus} threads) seed {p.hex('seed', 16)}...")
    say("randomx", f"allocated 2336 MB (2080+256) huge pages 0% 0/1168 +JIT ({380 + p.number('jit', 60)} ms)", 0.4)
    say("randomx", f"dataset ready ({3100 + p.number('dataset', 500)} ms)", 3.3)
    say("cpu", f"use profile  rx  ({p.vcpus} threads) scratchpad 2048 KB")
    say("cpu", f"READY threads {p.vcpus}/{p.vcpus} ({p.vcpus}) huge pages 0% 0/{p.vcpus} memory {p.vcpus * 2048} KB (7 ms)", 0.01)
    raise StillRunning


@template("make")
def _make(c: Call) -> Optional[int]:
    if "--version" in c.args or "-v" in c.args:
        c.write("GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\n")
        return 0
    folder = option(c.args, "-C") or "."
    file = option(c.args, "-f") or next((f"{folder}/{n}" for n in ("GNUmakefile", "makefile", "Makefile") if c.vst.exists(f"{folder}/{n}")), "")
    if not file or not c.vst.exists(file):
        c.error("make: *** No targets specified and no makefile found.  Stop.\n")
        return 2
    names: Dict[str, str] = {"CC": "cc", "MAKE": "make"}
    recipes: Dict[str, List[str]] = {}
    current = ""
    for line in c.vst.read_file(file).splitlines():
        setting = re.match(r"^(\w+)\s*[:?+]?=\s*(.*)$", line)
        rule = re.match(r"^([\w./%-]+)[^:=]*:(?!=)\s*(.*)$", line)
        if line.startswith("\t") and current:
            recipes[current].append(line.strip())
        elif setting:
            names[setting.group(1)] = setting.group(2)
        elif rule and not rule.group(1).startswith("."):
            current = rule.group(1)
            recipes[current] = [f"\0{d}" for d in rule.group(2).split()]
    goals = [a for a in words(c.args, ("-C", "-f", "-j")) if a in recipes or "=" not in a] or [next(iter(recipes), "")]

    def build(goal: str, depth: int = 0) -> int:
        if goal not in recipes:
            if c.vst.exists(goal):
                return 0
            c.error(f"make: *** No rule to make target '{goal}'.  Stop.\n")
            return 2
        for line in recipes[goal]:
            c.sh.step()
            if line.startswith("\0"):
                if depth < 10 and build(line[1:], depth + 1):
                    return 2
                continue
            text = re.sub(r"\$[({](\w+)[)}]", lambda m: names.get(m.group(1), ""), line.lstrip("@-")).replace("$@", goal).replace("$$", "$")
            text = text.replace("$<", (recipes[goal] + ["\0"])[0][1:]).replace("$^", " ".join(x[1:] for x in recipes[goal] if x.startswith("\0")))
            if not line.startswith("@"):
                c.write(text + "\n")
            code = c.sh.run_script(text, c.io, "sh")
            if code and not line.startswith("-"):
                c.error(f"make: *** [{file.split('/')[-1]}: {goal}] Error {code}\n")
                return 2
        return 0
    return next((code for code in (build(g) for g in goals) if code), 0)


@template("git")
def _git(c: Call) -> Optional[int]:
    v, args = c.vst, c.args
    plain = words(args, ("-C", "-c", "-b", "--branch", "--depth", "-m"))
    verb = plain[0] if plain else ""
    if "--version" in args or verb == "version":
        c.write("git version 2.34.1\n")
        return 0
    if verb == "clone" and len(plain) > 1:
        url = plain[1]
        name = plain[2] if len(plain) > 2 else re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1])
        if v.exists(name) and v.entries(v.lookup(name)):
            c.error(f"fatal: destination path '{name}' already exists and is not an empty directory.\n")
            return 128
        c.error(f"Cloning into '{name}'...\n")
        c.sh.observe("url", url)
        if "internal" in url:
            c.sh.delay(1)
            c.error(f"fatal: could not read Username for 'https://{re.sub(r'^https?://', '', url).split('/')[0]}': terminal prompts disabled\n")
            return 128
        count = 40 + v.profile.number("git" + url, 900)
        c.sh.delay(1.8)
        c.error(f"remote: Enumerating objects: {count}, done.\nremote: Counting objects: 100% ({count}/{count}), done.\nremote: Compressing objects: 100% ({count * 2 // 3}/{count * 2 // 3}), done.\nremote: Total {count} (delta {count // 3}), reused {count // 2} (delta {count // 4}), pack-reused 0\nReceiving objects: 100% ({count}/{count}), {count * 7}.41 KiB | 9.12 MiB/s, done.\nResolving deltas: 100% ({count // 3}/{count // 3}), done.\n")
        for folder in ("", "/.git"):
            v.make_dirs(name + folder)
        v.write_file(f"{name}/.git/HEAD", "ref: refs/heads/main\n")
        v.write_file(f"{name}/.git/config", f"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
        v.write_file(f"{name}/README.md", f"# {name.split('/')[-1]}\n")
        return 0
    if verb == "init":
        target = plain[1] if len(plain) > 1 else "."
        v.make_dirs(f"{target}/.git")
        v.write_file(f"{target}/.git/HEAD", "ref: refs/heads/master\n")
        c.write(f"Initialized empty Git repository in {v.abspath(target)}/.git/\n")
        return 0
    if verb == "config":
        return 0 if len(plain) > 2 else 1
    if not v.exists(".git"):
        c.error("fatal: not a git repository (or any of the parent directories): .git\n")
        return 128
    if verb == "status":
        c.write("On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n")
        return 0
    if verb in ("add", "fetch", "checkout"):
        return 0
    if verb == "pull":
        c.write("Already up to date.\n")
        return 0
    return None


@template("psql", "pg_dump")
def _psql(c: Call) -> Optional[int]:
    v, args = c.vst, c.args
    if "--version" in args or "-V" in args:
        c.write(f"{c.name} (PostgreSQL) 14.15 (Ubuntu 14.15-0ubuntu0.22.04.1)\n")
        return 0
    host, user = option(args, "-h", "--host"), option(args, "-U", "--username") or v.current_user
    if host and host not in ("localhost", "127.0.0.1"):
        c.sh.delay(5)
        c.error(f"psql: error: connection to server at \"{host}\", port 5432 failed: Connection timed out\n\tIs the server running on that host and accepting TCP/IP connections?\n")
        return 2
    if not any(s["local_addr"].endswith(":5432") for s in v.sockets):
        c.error("psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: No such file or directory\n\tIs the server running locally and accepting connections on that socket?\n")
        return 2
    if host:
        c.error(f"psql: error: connection to server at \"{host}\", port 5432 failed: FATAL:  password authentication failed for user \"{user}\"\n")
        return 2
    if user != "postgres" or v.current_user != "postgres":
        c.error("psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  " + (f"role \"{user}\" does not exist\n" if user != "postgres" else "Peer authentication failed for user \"postgres\"\n"))
        return 2
    query = option(args, "-c", "--command") or ("\\l" if "-l" in args else "")
    if query.strip() in ("\\l", "\\list"):
        c.write("                              List of databases\n   Name    |  Owner   | Encoding | Collate |  Ctype  |   Access privileges   \n-----------+----------+----------+---------+---------+-----------------------\n postgres  | postgres | UTF8     | C.UTF-8 | C.UTF-8 | \n sessions  | postgres | UTF8     | C.UTF-8 | C.UTF-8 | \n template0 | postgres | UTF8     | C.UTF-8 | C.UTF-8 | =c/postgres          +\n           |          |          |         |         | postgres=CTc/postgres\n template1 | postgres | UTF8     | C.UTF-8 | C.UTF-8 | =c/postgres          +\n           |          |          |         |         | postgres=CTc/postgres\n(4 rows)\n\n")
        return 0
    if re.fullmatch(r"select\s+version\(\);?", query.strip(), re.I):
        c.write("                                                                version                                                                 \n----------------------------------------------------------------------------------------------------------------------------------------\n PostgreSQL 14.15 (Ubuntu 14.15-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit\n(1 row)\n\n")
        return 0
    copied = re.search(r"copy\s+.*?(?:to|from)\s+program\s+'((?:[^']|'')*)'", query, re.I | re.S)
    if copied:                                                       # the classic way from SQL to a shell
        code = c.sh.run_script(copied.group(1).replace("''", "'"), c.io, "sh")
        c.write("COPY 1\n" if code == 0 else "")
        return 0
    if re.match(r"\s*(create|drop|alter|insert|update|delete)\s+(\w+)", query, re.I):
        c.write(" ".join(re.match(r"\s*(\w+)\s+(\w+)", query).groups()).upper() + "\n")
        return 0
    return None if query else 0


@template("redis-cli")
def _redis(c: Call) -> Optional[int]:
    v = c.vst
    plain = words(c.args, ("-h", "-p", "-a", "-n", "-u"))
    host = option(c.args, "-h")
    if host and host not in ("localhost", "127.0.0.1") or not any(s["local_addr"].endswith(":6379") for s in v.sockets):
        c.error(f"Could not connect to Redis at {host or '127.0.0.1'}:6379: Connection refused\n")
        return 1
    store: Dict[str, str] = v.extra.setdefault("redis", {"rate:limit:api": "482", "session:9f31c2": "{\"uid\":40211}", "feature:checkout_v2": "on"})
    settings: Dict[str, str] = v.extra.setdefault("redis_config", {"dir": "/data", "dbfilename": "dump.rdb", "requirepass": "", "maxmemory": "0"})
    lines = [plain] if plain else [shlex.split(x) for x in (c.io.stdin.read() or "").splitlines() if x.strip()]
    for item in lines:
        verb = item[0].lower()
        if verb == "ping":
            c.write("PONG\n")
        elif verb == "info":
            c.write(f"# Server\nredis_version:7.4.1\nredis_mode:standalone\nos:Linux {v.kernel} x86_64\ntcp_port:6379\nuptime_in_seconds:{int(v.uptime()) - 14}\nuptime_in_days:{int(v.uptime() // 86400)}\nconfig_file:\n\n# Keyspace\ndb0:keys={len(store)},expires=0,avg_ttl=0\n")
        elif verb == "keys":
            c.write("".join(f"{i}) \"{k}\"\n" for i, k in enumerate(sorted(store), 1)) or "(empty array)\n")
        elif verb == "get" and len(item) > 1:
            c.write(f"\"{store[item[1]]}\"\n" if item[1] in store else "(nil)\n")
        elif verb == "set" and len(item) > 2 and len(store) < 1000:
            store[item[1]] = item[2][:4000]
            c.write("OK\n")
        elif verb == "dbsize":
            c.write(f"(integer) {len(store)}\n")
        elif verb in ("flushall", "flushdb"):
            store.clear()
            c.write("OK\n")
        elif verb == "config" and len(item) > 2 and item[1].lower() == "get":
            c.write(f"1) \"{item[2]}\"\n2) \"{settings[item[2]]}\"\n" if item[2] in settings else "(empty array)\n")
        elif verb == "config" and len(item) > 3 and item[1].lower() == "set":
            settings[item[2]] = item[3]
            c.write("OK\n")
        elif verb in ("save", "bgsave"):
            c.write("OK\n" if verb == "save" else "Background saving started\n")
        else:
            c.write(f"(error) ERR unknown command '{item[0]}', with args beginning with: {' '.join(repr(x) for x in item[1:3])}\n")
    return 0


@template("nginx", "gpg", "npm", "sshd", "cron", "dockerd", "containerd")
def _servers(c: Call) -> Optional[int]:
    name, args = c.name.split("/")[-1], c.args
    if name == "nginx":
        if args[:1] in (["-v"], ["-V"]):
            c.error("nginx version: nginx/1.18.0 (Ubuntu)\n")
        elif args[:1] == ["-t"]:
            if c.vst.current_uid:
                c.error('nginx: [warn] the "user" directive makes sense only if the master process runs with super-user privileges, ignored in /etc/nginx/nginx.conf:1\nnginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: [emerg] open() "/run/nginx.pid" failed (13: Permission denied)\nnginx: configuration file /etc/nginx/nginx.conf test failed\n')
                return 1
            c.error("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n")
        else:
            return None
        return 0
    if args and args[0] in ("--version", "-v", "-V"):
        c.write({"gpg": "gpg (GnuPG) 2.2.27\nlibgcrypt 1.9.4\n", "npm": "10.8.2\n"}.get(name, f"{name} 1.0\n"))
        return 0
    if name == "gpg" and any("list" in a or a in ("-k", "-K") for a in args):
        with privileged(c.vst):
            c.vst.make_dirs(c.vst.env.get("HOME", "/") + "/.gnupg")
        return 0
    return None
