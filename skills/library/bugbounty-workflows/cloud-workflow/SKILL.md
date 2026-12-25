---
name: cloud-workflow
description: "Cloud & container security workflow (inspired by HexStrike AI): AWS/Azure/GCP posture, Kubernetes, containers and IaC. Invoke when the authorized target is a cloud account, a cluster, a container image or infrastructure-as-code. Credentials are operator-provided; stay in the authorized account/scope."
phase: scan
offensive: true
tags: [cloud, aws, azure, gcp, kubernetes, container, iac]
---

# Cloud & container security workflow

Only run against cloud accounts / clusters / images the engagement authorizes.
Cloud CLIs need operator-provided credentials (ask the operator via ask_operator;
never exfiltrate or hardcode keys). Record posture findings with the exact tool
output as evidence.

## Cloud posture (AWS / Azure / GCP)
```bash
prowler aws            # or: prowler azure / prowler gcp  — CIS/benchmark posture
scout suite aws        # multi-cloud auditing, HTML report
```
- Triage: public S3/buckets, over-permissive IAM, exposed secrets, unencrypted
  stores, open security groups. record_conclusion the account id + key misconfigs.

## Cloud exploitation (authorized only)
```bash
pacu     # AWS exploitation framework — enumerate + abuse IAM paths
```
- Privilege-escalation paths (IAM policy abuse), lateral movement across roles.
  Intrusive → approval gate; prove impact by effect (a resource you reached).

## Kubernetes
```bash
kube-hunter --remote <api>     # attack-surface hunting (authorized cluster)
kube-bench                     # CIS benchmark on a node
```
- Look for anonymous API access, exposed kubelet, RBAC gaps, privileged pods,
  mounted service-account tokens → container escape to the node.

## Containers & IaC (white-box)
```bash
trivy image <image:tag>        # CVEs + secrets in an image
trivy fs .                     # repo/filesystem scan
checkov -d .                   # IaC misconfig (Terraform/CloudFormation/K8s)
```

## Discipline
- Credentials are least-privilege and operator-supplied; do not create persistent
  backdoors. Destructive or account-changing actions need an approval gate.
- Stay within the authorized account/subscription/project and cluster.

Credit: workflow design inspired by HexStrike AI (MIT); see this folder's NOTICE.
