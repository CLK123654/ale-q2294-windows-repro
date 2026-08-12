from __future__ import annotations

import argparse
import csv
import ipaddress
import shutil
import subprocess
from pathlib import Path

import yaml


def load_yaml(path: Path):
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_documents(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [value for value in yaml.safe_load_all(handle) if value]


def read_rules(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    required = {
        "requirement_id",
        "source_namespace",
        "source_selector",
        "target_type",
        "target_namespace",
        "target_selector",
        "target_cidr",
        "target_except",
        "protocol",
        "port",
        "business_use",
    }
    if not rows or set(rows[0]) != required:
        raise ValueError("connectivity_rules.csv schema is invalid")
    keys = [row["requirement_id"] for row in rows]
    if len(keys) != len(set(keys)):
        raise ValueError("connectivity_rules.csv contains duplicate requirement_id")
    return rows


def parse_simple_selector(value: str) -> dict:
    key, expression = value.split("=", 1) if "=" in value else value.split(" in ", 1)
    key = key.strip()
    if " in " in value:
        return {
            "matchExpressions": [
                {"key": key, "operator": "In", "values": [item.strip() for item in expression.split("|")]}
            ]
        }
    return {"matchLabels": {key: expression.strip()}}


def selector_matches(selector: dict | None, labels: dict[str, str]) -> bool:
    selector = selector or {}
    for key, value in selector.get("matchLabels", {}).items():
        if labels.get(key) != value:
            return False
    for expression in selector.get("matchExpressions", []):
        key = expression["key"]
        operator = expression["operator"]
        values = expression.get("values", [])
        if operator == "In" and labels.get(key) not in values:
            return False
        if operator == "NotIn" and labels.get(key) in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def namespace_peer(namespace: str, namespace_labels: dict[str, dict[str, str]]) -> dict:
    labels = namespace_labels[namespace]
    if "tenant" in labels:
        return {"matchLabels": {"tenant": labels["tenant"]}}
    if "platform-role" in labels:
        return {"matchLabels": {"platform-role": labels["platform-role"]}}
    return {"matchLabels": {"kubernetes.io/metadata.name": namespace}}


def policy(name: str, namespace: str, selector: dict, directions: list[str], rules: dict | None = None) -> dict:
    spec = {"podSelector": selector, "policyTypes": directions}
    if rules:
        spec.update(rules)
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def build_policies(rules: list[dict[str, str]], contract: dict, namespace_labels: dict[str, dict[str, str]]) -> list[dict]:
    spec = contract["spec"]
    result: list[dict] = []
    for namespace in spec["tenantNamespaces"]:
        result.append(policy("default-deny", namespace, {}, spec["defaultDeny"]["tenantDirections"]))
    result.append(
        policy(
            "default-deny-shared-ingress",
            spec["sharedNamespace"],
            {},
            spec["defaultDeny"]["sharedDirections"],
        )
    )

    for row in rules:
        requirement = row["requirement_id"].lower()
        source_namespace = row["source_namespace"]
        source_selector = parse_simple_selector(row["source_selector"])
        port = {"protocol": row["protocol"], "port": int(row["port"])}
        if row["target_type"] == "pod":
            target_namespace = row["target_namespace"]
            target_selector = parse_simple_selector(row["target_selector"])
            egress_peer: dict = {"podSelector": target_selector}
            if target_namespace != source_namespace:
                egress_peer["namespaceSelector"] = namespace_peer(target_namespace, namespace_labels)
            ingress_peer: dict = {"podSelector": source_selector}
            if target_namespace != source_namespace:
                ingress_peer["namespaceSelector"] = namespace_peer(source_namespace, namespace_labels)
            result.append(
                policy(
                    f"allow-{requirement}-egress",
                    source_namespace,
                    source_selector,
                    ["Egress"],
                    {"egress": [{"to": [egress_peer], "ports": [port]}]},
                )
            )
            result.append(
                policy(
                    f"allow-{requirement}-ingress",
                    target_namespace,
                    target_selector,
                    ["Ingress"],
                    {"ingress": [{"from": [ingress_peer], "ports": [port]}]},
                )
            )
        elif row["target_type"] == "ipBlock":
            ip_block = {"cidr": row["target_cidr"]}
            if row["target_except"]:
                ip_block["except"] = [part.strip() for part in row["target_except"].split("|")]
            result.append(
                policy(
                    f"allow-{requirement}-egress",
                    source_namespace,
                    source_selector,
                    ["Egress"],
                    {"egress": [{"to": [{"ipBlock": ip_block}], "ports": [port]}]},
                )
            )
        else:
            raise ValueError(f"unknown target_type for {row['requirement_id']}")
    return result


def policy_selects(policy_value: dict, workload: dict) -> bool:
    return policy_value["metadata"]["namespace"] == workload["namespace"] and selector_matches(
        policy_value["spec"].get("podSelector"), workload["labels"]
    )


def port_matches(rule: dict, protocol: str, port: int) -> bool:
    values = rule.get("ports")
    if values is None:
        return True
    return any(value.get("protocol", "TCP") == protocol and int(value["port"]) == port for value in values)


def peer_matches(
    peer: dict,
    policy_namespace: str,
    workload: dict | None,
    ip_value: str | None,
    namespace_labels: dict[str, dict[str, str]],
) -> bool:
    if "ipBlock" in peer:
        if not ip_value:
            return False
        address = ipaddress.ip_address(ip_value)
        block = peer["ipBlock"]
        if address not in ipaddress.ip_network(block["cidr"]):
            return False
        return not any(address in ipaddress.ip_network(value) for value in block.get("except", []))
    if workload is None:
        return not peer
    if "namespaceSelector" in peer:
        if not selector_matches(peer["namespaceSelector"], namespace_labels[workload["namespace"]]):
            return False
    elif "podSelector" in peer and workload["namespace"] != policy_namespace:
        return False
    if "podSelector" in peer and not selector_matches(peer["podSelector"], workload["labels"]):
        return False
    return True


def direction_allowed(
    policies: list[dict],
    direction: str,
    subject: dict,
    peer_workload: dict | None,
    peer_ip: str | None,
    protocol: str,
    port: int,
    namespace_labels: dict[str, dict[str, str]],
) -> tuple[bool, list[str]]:
    selected = [
        value
        for value in policies
        if direction in value["spec"].get("policyTypes", []) and policy_selects(value, subject)
    ]
    if not selected:
        return True, ["NOT_ISOLATED"]
    rule_key = "egress" if direction == "Egress" else "ingress"
    peer_key = "to" if direction == "Egress" else "from"
    matched: list[str] = []
    for value in selected:
        for rule in value["spec"].get(rule_key, []):
            if not port_matches(rule, protocol, port):
                continue
            peers = rule.get(peer_key)
            if peers is None or any(
                peer_matches(peer, value["metadata"]["namespace"], peer_workload, peer_ip, namespace_labels)
                for peer in peers
            ):
                matched.append(value["metadata"]["name"])
    return bool(matched), sorted(set(matched))


def find_workloads(workloads: list[dict], namespace: str, selector_text: str) -> list[dict]:
    selector = parse_simple_selector(selector_text)
    return [
        value
        for value in workloads
        if value["namespace"] == namespace and selector_matches(selector, value["labels"])
    ]


def evaluate_rule(
    row: dict[str, str],
    policies: list[dict],
    workloads: list[dict],
    namespace_labels: dict[str, dict[str, str]],
) -> dict[str, str | int]:
    sources = find_workloads(workloads, row["source_namespace"], row["source_selector"])
    if not sources:
        raise ValueError(f"no source workloads for {row['requirement_id']}")
    protocol = row["protocol"]
    port = int(row["port"])
    egress_names: set[str] = set()
    ingress_names: set[str] = set()
    if row["target_type"] == "pod":
        targets = find_workloads(workloads, row["target_namespace"], row["target_selector"])
        if not targets:
            raise ValueError(f"no target workloads for {row['requirement_id']}")
        for source in sources:
            for target in targets:
                egress_allowed, egress = direction_allowed(
                    policies, "Egress", source, target, None, protocol, port, namespace_labels
                )
                ingress_allowed, ingress = direction_allowed(
                    policies, "Ingress", target, source, None, protocol, port, namespace_labels
                )
                if not (egress_allowed and ingress_allowed):
                    raise ValueError(f"required pod path denied for {row['requirement_id']}")
                egress_names.update(egress)
                ingress_names.update(ingress)
        target_count = len(targets)
    else:
        network = ipaddress.ip_network(row["target_cidr"])
        excluded = [ipaddress.ip_network(value) for value in row["target_except"].split("|") if value]
        target_ip = next(str(value) for value in network.hosts() if not any(value in block for block in excluded))
        for source in sources:
            egress_allowed, egress = direction_allowed(
                policies, "Egress", source, None, target_ip, protocol, port, namespace_labels
            )
            if not egress_allowed:
                raise ValueError(f"required IP path denied for {row['requirement_id']}")
            egress_names.update(egress)
        ingress_names.add("NOT_APPLICABLE")
        target_count = 1
    return {
        "requirement_id": row["requirement_id"],
        "source_count": len(sources),
        "target_count": target_count,
        "protocol": protocol,
        "port": port,
        "egress_policies": "|".join(sorted(egress_names)),
        "ingress_policies": "|".join(sorted(ingress_names)),
        "business_use": row["business_use"],
        "status": "PASS",
    }


def parse_endpoint(value: str, workloads: list[dict]) -> tuple[dict | None, str | None]:
    namespace, target = value.split("/", 1)
    if namespace.count(".") == 3 and target == "":
        return None, namespace
    if "=" in target:
        matches = find_workloads(workloads, namespace, target)
        if len(matches) != 1:
            raise ValueError(f"forbidden check target is not unique: {value}")
        return matches[0], None
    return None, namespace


def check_forbidden(
    checks: list[dict], policies: list[dict], workloads: list[dict], namespace_labels: dict[str, dict[str, str]]
) -> None:
    for check in checks:
        source_matches = find_workloads(workloads, *check["source"].split("/", 1))
        if len(source_matches) != 1:
            raise ValueError(f"forbidden check source is not unique: {check['check_id']}")
        target_value = check["target"]
        target_workload: dict | None = None
        target_ip: str | None = None
        if "/" in target_value:
            namespace, selector = target_value.split("/", 1)
            matches = find_workloads(workloads, namespace, selector)
            if len(matches) != 1:
                raise ValueError(f"forbidden check target is not unique: {check['check_id']}")
            target_workload = matches[0]
        else:
            target_ip = target_value
        source = source_matches[0]
        protocol = check["protocol"]
        port = int(check["port"])
        egress_allowed, _ = direction_allowed(
            policies, "Egress", source, target_workload, target_ip, protocol, port, namespace_labels
        )
        ingress_allowed = True
        if target_workload:
            ingress_allowed, _ = direction_allowed(
                policies, "Ingress", target_workload, source, None, protocol, port, namespace_labels
            )
        if egress_allowed and ingress_allowed:
            raise ValueError(f"forbidden path opened: {check['check_id']}")


def starter_findings(path: Path) -> list[dict[str, str]]:
    documents = load_documents(path)
    findings: list[dict[str, str]] = []
    for value in documents:
        name = value["metadata"]["name"]
        namespace = value["metadata"]["namespace"]
        for rule in value["spec"].get("egress", []):
            peers = rule.get("to")
            if peers == [] or peers is None:
                findings.append(
                    {
                        "finding_id": "FIND-WIDE-EGRESS",
                        "resource": f"{namespace}/{name}",
                        "problem": "未限定出口目标",
                        "evidence": "egress规则缺少to范围",
                        "required_action": "按业务目标限定peer",
                        "status": "OPEN",
                    }
                )
            if peers and any("namespaceSelector" in peer for peer in peers) and any(
                "podSelector" in peer for peer in peers
            ) and not any("namespaceSelector" in peer and "podSelector" in peer for peer in peers):
                findings.append(
                    {
                        "finding_id": "FIND-SPLIT-PEER",
                        "resource": f"{namespace}/{name}",
                        "problem": "命名空间与Pod选择器被拆成并列peer",
                        "evidence": "同一规则中的peer按OR匹配",
                        "required_action": "在同一个peer中组合两个选择器",
                        "status": "OPEN",
                    }
                )
            for peer in peers or []:
                if peer.get("ipBlock", {}).get("cidr") == "0.0.0.0/0":
                    findings.append(
                        {
                            "finding_id": "FIND-WIDE-CIDR",
                            "resource": f"{namespace}/{name}",
                            "problem": "对象存储出口使用全网CIDR",
                            "evidence": "ipBlock.cidr为0.0.0.0/0",
                            "required_action": "采用合同CIDR并配置except",
                            "status": "OPEN",
                        }
                    )
    findings.sort(key=lambda row: row["finding_id"])
    expected = {"FIND-SPLIT-PEER", "FIND-WIDE-CIDR", "FIND-WIDE-EGRESS"}
    if {row["finding_id"] for row in findings} != expected:
        raise ValueError("starter findings do not match expected defect classes")
    return findings


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def powershell_script() -> str:
    return """param(
  [string]$ManifestDir = \"manifests\",
  [string]$OutputFile = \"built/networkpolicies.yaml\"
)

$ErrorActionPreference = \"Stop\"
$version = kubectl version --client --output=json | ConvertFrom-Json
if ($version.clientVersion.gitVersion -ne \"v1.32.6\") {
  throw \"kubectl v1.32.6 is required\"
}

$outputDirectory = Split-Path -Parent $OutputFile
if ($outputDirectory) {
  New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
}

kubectl kustomize $ManifestDir | Out-File -FilePath $OutputFile -Encoding utf8NoBOM
if ($LASTEXITCODE -ne 0) {
  exit $LASTEXITCODE
}

Write-Output \"Manifest review build completed\"
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--kubectl", required=True)
    args = parser.parse_args()

    input_root = Path(args.input).resolve()
    output_root = Path(args.output).resolve()
    kubectl = Path(args.kubectl).resolve()
    if output_root.exists() and any(output_root.iterdir()):
        raise ValueError("output directory must be empty")
    output_root.mkdir(parents=True, exist_ok=True)

    namespaces_value = load_yaml(input_root / "inventory/namespaces.yaml")
    workloads_value = load_yaml(input_root / "inventory/workloads.yaml")
    contract = load_yaml(input_root / "requirements/policy_contract.yaml")
    rules = read_rules(input_root / "requirements/connectivity_rules.csv")
    namespace_labels = {
        item["metadata"]["name"]: item["metadata"].get("labels", {}) for item in namespaces_value["items"]
    }
    workloads = workloads_value["items"]
    for row in rules:
        if row["source_namespace"] not in namespace_labels:
            raise ValueError(f"unknown source namespace for {row['requirement_id']}")
        if row["target_type"] == "pod" and row["target_namespace"] not in namespace_labels:
            raise ValueError(f"unknown target namespace for {row['requirement_id']}")

    object_rule = next(row for row in rules if row["requirement_id"] == "NET-11")
    object_contract = contract["spec"]["objectStore"]
    if object_rule["target_cidr"] != object_contract["cidr"] or object_rule["target_except"] not in object_contract["except"]:
        raise ValueError("NET-11 and objectStore contract disagree")

    policies = build_policies(rules, contract, namespace_labels)
    manifest_root = output_root / "manifests"
    manifest_root.mkdir(parents=True, exist_ok=True)
    manifest_value = "\n---\n".join(
        yaml.safe_dump(value, sort_keys=False, allow_unicode=True).strip() for value in policies
    ) + "\n"
    (manifest_root / "tenant-policies.yaml").write_bytes(manifest_value.encode("utf-8"))
    (manifest_root / "kustomization.yaml").write_bytes(
        b"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - tenant-policies.yaml\n"
    )

    built = subprocess.run(
        [str(kubectl), "kustomize", str(manifest_root)], check=False, capture_output=True
    )
    if built.returncode != 0:
        raise RuntimeError(built.stderr.decode("utf-8", errors="replace"))
    (output_root / "built").mkdir(parents=True, exist_ok=True)
    (output_root / "built/networkpolicies.yaml").write_bytes(built.stdout)
    built_policies = [value for value in yaml.safe_load_all(built.stdout) if value]
    if any(value.get("apiVersion") != contract["spec"]["policyApiVersion"] or value.get("kind") != "NetworkPolicy" for value in built_policies):
        raise ValueError("built manifest contains a non-NetworkPolicy resource")

    rule_rows = [evaluate_rule(row, built_policies, workloads, namespace_labels) for row in rules]
    check_forbidden(
        contract["spec"]["forbiddenChecks"], built_policies, workloads, namespace_labels
    )
    write_csv(
        output_root / "reports/policy_rule_review.csv",
        rule_rows,
        [
            "requirement_id",
            "source_count",
            "target_count",
            "protocol",
            "port",
            "egress_policies",
            "ingress_policies",
            "business_use",
            "status",
        ],
    )
    findings = starter_findings(input_root / "starter/tenant-policies.yaml")
    write_csv(
        output_root / "reports/starter_findings.csv",
        findings,
        ["finding_id", "resource", "problem", "evidence", "required_action", "status"],
    )

    scope_rows = []
    managed_namespaces = contract["spec"]["tenantNamespaces"] + [contract["spec"]["sharedNamespace"]]
    for namespace in managed_namespaces:
        workload_count = sum(value["namespace"] == namespace for value in workloads)
        required_count = sum(
            row["source_namespace"] == namespace or row["target_namespace"] == namespace for row in rules
        )
        selected = [value for value in built_policies if value["metadata"]["namespace"] == namespace]
        ingress_default = any(
            value["spec"].get("podSelector") == {}
            and "Ingress" in value["spec"].get("policyTypes", [])
            and not value["spec"].get("ingress")
            for value in selected
        )
        egress_default = any(
            value["spec"].get("podSelector") == {}
            and "Egress" in value["spec"].get("policyTypes", [])
            and not value["spec"].get("egress")
            for value in selected
        )
        expected_egress = namespace in contract["spec"]["tenantNamespaces"]
        if not ingress_default or egress_default != expected_egress:
            raise ValueError(f"default deny scope mismatch for {namespace}")
        scope_rows.append(
            {
                "namespace": namespace,
                "workload_count": workload_count,
                "required_rule_count": required_count,
                "default_deny_ingress": str(ingress_default).lower(),
                "default_deny_egress": str(egress_default).lower(),
                "status": "PASS",
            }
        )
    write_csv(
        output_root / "reports/rollout_scope.csv",
        scope_rows,
        [
            "namespace",
            "workload_count",
            "required_rule_count",
            "default_deny_ingress",
            "default_deny_egress",
            "status",
        ],
    )
    (output_root / "commands").mkdir(parents=True, exist_ok=True)
    (output_root / "commands/manifest_review.ps1").write_bytes(powershell_script().encode("utf-8"))


if __name__ == "__main__":
    main()
