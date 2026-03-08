# KAKU — AWS Security Assessment Framework

```
██╗  ██╗ █████╗ ██╗  ██╗██╗   ██╗
██║ ██╔╝██╔══██╗██║ ██╔╝██║   ██║
█████╔╝ ███████║█████╔╝ ██║   ██║
██╔═██╗ ██╔══██║██╔═██╗ ██║   ██║
██║  ██╗██║  ██║██║  ██╗╚██████╔╝
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝
```

**GUI-based AWS security assessment framework. Inspired by Pacu. Real boto3 calls only — no simulation.**

---

## ⚠ Legal Notice
For **authorized** penetration testing and security research only.  
Always obtain explicit written permission before testing any AWS environment.

---

## 🚀 Quick Start

```bash
pip install boto3
python kaku.py
```

Tkinter is included with standard Python — no extra install needed.

---

## 📁 Project Structure

```
kaku/
├── kaku.py                    ← Main app (run this)
├── requirements.txt
├── core/
│   ├── session.py             ← Session & loot manager
│   └── aws_client.py          ← boto3 client factory
├── ui/
│   └── theme.py               ← Colors, fonts, widget helpers
└── modules/
    ├── mod_identity.py        ← WhoAmI, Account Summary
    ├── mod_iam.py             ← IAM Users, Roles, Groups, Password Policy
    ├── mod_s3.py              ← S3 Bucket Audit
    ├── mod_ec2.py             ← EC2, Security Groups, Snapshots, EIPs, AMIs
    ├── mod_secrets.py         ← Secrets Manager + SSM Parameter Store
    ├── mod_cloudtrail.py      ← CloudTrail audit + recent events
    ├── mod_credaudit.py       ← Credential Report, MFA, Key Ages
    ├── mod_misc.py            ← Lambda, RDS, Network, GuardDuty, PrivEsc
    └── mod_extras.py          ← KMS, CloudWatch, SNS/SQS, ECS/EKS
```

---

## 🔒 Modules (20 total)

### CORE
| Module | What it does |
|--------|-------------|
| **Identity** | `sts:GetCallerIdentity`, `iam:GetAccountSummary` |
| **Credential Audit** | Credential report, MFA check, key age analysis |
| **PrivEsc** | 17 IAM privilege escalation vector checks |

### AWS SERVICES
| Module | Commands |
|--------|---------|
| **IAM Enum** | Users, roles, groups, custom policies, password policy, access keys |
| **S3 Audit** | Bucket listing, public access block, ACL, encryption, versioning, logging, policy |
| **EC2 Enum** | Instances, security groups, key pairs, snapshots, Elastic IPs, owned AMIs |
| **RDS** | DB instances, clusters, manual snapshots, deletion protection |
| **Lambda** | Functions, environment variables, resource policies |
| **Network** | VPCs, subnets, route tables, NACLs, VPC peering |
| **Secrets** | Secrets Manager list + peek, SSM describe + get |
| **KMS** | Keys, key rotation status, key policies |
| **SNS/SQS** | Topics, queues, public policy detection |
| **ECS/EKS** | Clusters, services, Kubernetes public endpoint check |

### MONITORING
| Module | Commands |
|--------|---------|
| **CloudTrail** | Trail status, event selectors, recent API events |
| **CloudWatch** | Alarms, log groups (retention), AWS Config status |
| **GuardDuty** | Detector status, data sources, active findings |

---

## 🔑 Credentials

KAKU uses real AWS credentials. Three ways to set them:

1. **SESSION tab** — Enter Access Key ID + Secret Key directly in the GUI
2. **Load Env** button — Reads `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` from environment
3. **AWS Profile** — If no explicit keys are set, falls back to `~/.aws/credentials`

Session is persisted to `~/.kaku_session.json`.

---

## 🎯 Findings & Loot

- All modules automatically create **Findings** (CRITICAL/HIGH/MEDIUM/LOW) for misconfigurations
- Collected data is stored in **Loot** (ARNs, key IDs, credentials, resource names)
- Export findings as **Markdown report** or **JSON** from the Findings tab
# Kaku
# Kaku
# Kaku
# Kaku
# Kaku
# Kaku
