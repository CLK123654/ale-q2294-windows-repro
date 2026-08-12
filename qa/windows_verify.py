from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "task"
RUN_ROOT = ROOT / ".qa-run"
EVIDENCE = ROOT / "evidence"


def run(command: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=timeout, check=False)


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256(path)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def extract(path: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path) as archive:
        archive.extractall(destination)


def build(input_root: Path, output_root: Path, kubectl: str) -> subprocess.CompletedProcess:
    return run(
        [
            sys.executable,
            str(ROOT / "implementation/build_reference.py"),
            "--input",
            str(input_root),
            "--output",
            str(output_root),
            "--kubectl",
            kubectl,
        ]
    )


def write_csv(path: Path, rows: list[dict[str, str]], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def clean_root(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def parsed_yaml(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [value for value in yaml.safe_load_all(handle) if value]


def main() -> None:
    clean_root(RUN_ROOT)
    clean_root(EVIDENCE)
    expected_hashes = json.loads((ROOT / "qa/expected_hashes.json").read_text(encoding="utf-8"))
    actual_hashes = {name: sha256(TASK / name) for name in expected_hashes}
    if actual_hashes != expected_hashes:
        raise AssertionError("attachment hashes do not match expected_hashes.json")
    (EVIDENCE / "attachment-hashes.json").write_text(
        json.dumps(actual_hashes, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    kubectl = os.getenv("ALE_KUBECTL_EXE") or shutil.which("kubectl")
    if not kubectl:
        raise RuntimeError("kubectl is not available")
    version = run([kubectl, "version", "--client", "--output=json"])
    if version.returncode != 0:
        raise RuntimeError(version.stderr)
    version_value = json.loads(version.stdout)
    if version_value["clientVersion"]["gitVersion"] != "v1.32.6":
        raise AssertionError("kubectl version is not v1.32.6")

    reference_root = RUN_ROOT / "reference"
    extract(TASK / "reference.zip", reference_root)
    reference_tree = tree_hashes(reference_root)
    generated_paths = sorted(reference_tree)
    input_archive_hash = sha256(TASK / "输入数据包.zip")
    clean_runs: list[dict] = []
    for root_id in ["clean-a", "clean-b"]:
        base = RUN_ROOT / root_id
        input_root = base / "input"
        extract(TASK / "输入数据包.zip", input_root)
        input_before = tree_hashes(input_root)
        for process_index in [1, 2]:
            output_root = base / f"run-{process_index}"
            process = build(input_root, output_root, kubectl)
            if process.returncode != 0:
                raise RuntimeError(process.stderr)
            if tree_hashes(output_root) != reference_tree:
                raise AssertionError(f"{root_id} run {process_index} does not match Reference")
            clean_runs.append(
                {
                    "root_id": root_id,
                    "process_index": process_index,
                    "return_code": process.returncode,
                    "generated_paths": generated_paths,
                    "reference_match": True,
                }
            )
        if tree_hashes(input_root) != input_before:
            raise AssertionError(f"{root_id} input changed")
    if sha256(TASK / "输入数据包.zip") != input_archive_hash:
        raise AssertionError("input archive changed")

    positive_root = RUN_ROOT / "positive-mutation"
    positive_input = positive_root / "input"
    extract(TASK / "输入数据包.zip", positive_input)
    csv_path = positive_input / "requirements/connectivity_rules.csv"
    with csv_path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
        fieldnames = list(reader.fieldnames or [])
    row = next(value for value in rows if value["requirement_id"] == "NET-11")
    row["target_cidr"] = "203.0.113.32/28"
    row["target_except"] = "203.0.113.35/32"
    row["business_use"] = "对象存储灾备上传"
    write_csv(csv_path, rows, fieldnames)
    contract_path = positive_input / "requirements/policy_contract.yaml"
    contract = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    contract["spec"]["objectStore"]["cidr"] = "203.0.113.32/28"
    contract["spec"]["objectStore"]["except"] = ["203.0.113.35/32"]
    contract_path.write_text(
        yaml.safe_dump(contract, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    positive_output = positive_root / "output"
    positive_process = build(positive_input, positive_output, kubectl)
    if positive_process.returncode != 0:
        raise RuntimeError(positive_process.stderr)
    positive_tree = tree_hashes(positive_output)
    if positive_tree == reference_tree:
        raise AssertionError("positive mutation did not change behavior")
    built_text = (positive_output / "built/networkpolicies.yaml").read_text(encoding="utf-8")
    review_text = (positive_output / "reports/policy_rule_review.csv").read_text(encoding="utf-8")
    if "203.0.113.32/28" not in built_text or "对象存储灾备上传" not in review_text:
        raise AssertionError("positive mutation did not reach the business outputs")
    positive_evidence = {
        "requirement_id": "NET-11",
        "before_cidr": "203.0.113.16/28",
        "after_cidr": "203.0.113.32/28",
        "before_except": "203.0.113.19/32",
        "after_except": "203.0.113.35/32",
        "manifest_changed": True,
        "review_report_changed": True,
    }
    (EVIDENCE / "positive-case.json").write_text(
        json.dumps(positive_evidence, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    negative_root = RUN_ROOT / "negative-duplicate-requirement"
    negative_input = negative_root / "input"
    extract(TASK / "输入数据包.zip", negative_input)
    negative_csv = negative_input / "requirements/connectivity_rules.csv"
    with negative_csv.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        negative_rows = list(reader)
        negative_fields = list(reader.fieldnames or [])
    negative_rows[1]["requirement_id"] = negative_rows[0]["requirement_id"]
    write_csv(negative_csv, negative_rows, negative_fields)
    negative_output = negative_root / "output"
    negative_process = build(negative_input, negative_output, kubectl)
    if negative_process.returncode == 0:
        raise AssertionError("duplicate requirement_id was accepted")
    if negative_output.exists() and any(negative_output.rglob("*")):
        raise AssertionError("negative case left stale deliverables")
    (EVIDENCE / "negative-case.log").write_text(
        negative_process.stdout + negative_process.stderr, encoding="utf-8"
    )

    schema_results: dict[str, dict] = {}
    for case_name in ["contract_mismatch", "unknown_namespace", "starter_without_findings"]:
        case_root = RUN_ROOT / f"schema-{case_name}"
        case_input = case_root / "input"
        extract(TASK / "输入数据包.zip", case_input)
        if case_name == "contract_mismatch":
            path = case_input / "requirements/policy_contract.yaml"
            value = yaml.safe_load(path.read_text(encoding="utf-8"))
            value["spec"]["objectStore"]["cidr"] = "198.51.100.0/24"
            path.write_text(yaml.safe_dump(value, sort_keys=False, allow_unicode=True), encoding="utf-8")
        elif case_name == "unknown_namespace":
            path = case_input / "requirements/connectivity_rules.csv"
            with path.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                values = list(reader)
                names = list(reader.fieldnames or [])
            values[0]["source_namespace"] = "tenant-missing"
            write_csv(path, values, names)
        else:
            path = case_input / "starter/tenant-policies.yaml"
            path.write_text(
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: safe\n  namespace: tenant-alpha\nspec:\n  podSelector: {}\n  policyTypes: [Egress]\n  egress: []\n",
                encoding="utf-8",
            )
        output = case_root / "output"
        process = build(case_input, output, kubectl)
        schema_results[case_name] = {"return_code": process.returncode, "rejected": process.returncode != 0}
        if process.returncode == 0:
            raise AssertionError(f"schema case {case_name} was accepted")
    (EVIDENCE / "schema-negative.json").write_text(
        json.dumps(schema_results, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    powershell_evidence = {
        "executed": False,
        "return_code": None,
        "kubectl_operations": ["version --client", "kustomize"],
        "parsed_manifest_match": False,
    }
    if os.name == "nt":
        pwsh = shutil.which("pwsh")
        if not pwsh:
            raise RuntimeError("PowerShell7 is not available")
        output_root = RUN_ROOT / "clean-a/run-2"
        ps_output = EVIDENCE / "powershell-built.yaml"
        script = output_root / "commands/manifest_review.ps1"
        source = script.read_text(encoding="utf-8").lower()
        for forbidden in ["current-context", "kubectl apply", "kubectl diff", "kubectl get", "kubectl exec"]:
            if forbidden in source:
                raise AssertionError(f"PowerShell script contains {forbidden}")
        process = run(
            [
                pwsh,
                "-NoProfile",
                "-File",
                str(script),
                "-ManifestDir",
                str(output_root / "manifests"),
                "-OutputFile",
                str(ps_output),
            ]
        )
        (EVIDENCE / "powershell-output.log").write_text(
            process.stdout + process.stderr, encoding="utf-8"
        )
        if process.returncode != 0:
            raise RuntimeError(process.stderr)
        parsed_match = parsed_yaml(ps_output) == parsed_yaml(reference_root / "built/networkpolicies.yaml")
        if not parsed_match:
            raise AssertionError("PowerShell kustomize result does not match Reference semantics")
        powershell_evidence = {
            "executed": True,
            "return_code": process.returncode,
            "kubectl_operations": ["version --client", "kustomize"],
            "parsed_manifest_match": True,
        }

    node_path = shutil.which("node")
    node_version = run([node_path, "--version"]).stdout.strip() if node_path else "not available"
    summary = {
        "result": "PASS",
        "commit_sha": os.getenv("GITHUB_SHA", "local"),
        "workflow_run_id": os.getenv("GITHUB_RUN_ID", "local"),
        "runner_image": "windows-2025" if os.name == "nt" else "local",
        "runner_image_os": os.getenv("ImageOS", "local"),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "node_version": node_version,
        "kubectl_version": version_value["clientVersion"]["gitVersion"],
        "kustomize_version": version_value["kustomizeVersion"],
        "attachment_sha256": actual_hashes,
        "reference_path_count": len(reference_tree),
        "clean_directory_count": 2,
        "process_runs_per_directory": 2,
        "clean_runs": clean_runs,
        "positive_mutation": "PASS",
        "negative_case": "PASS",
        "schema_negative_cases": schema_results,
        "powershell_manifest_review": powershell_evidence,
    }
    (EVIDENCE / "windows-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
