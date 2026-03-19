# LambdaLabs — Agent Context Guide

This file provides essential context for AI agents (Architect, Code, Debug modes) working on the LambdaLabs project. Read this before making any changes.

---

## Project Overview

**LambdaLabs** is an AWS Privilege Escalation Educational Lab for Cortex Cloud demos. It deploys intentionally vulnerable AWS infrastructure and walks users through a 4-step attack chain via an interactive Python CLI.

- **Owner:** mabutbul
- **UC-ID:** CRTXDO-5614
- **Target environment:** Palo Alto Networks demo cloud (SCP-restricted AWS accounts)
- **Docker image:** `mickeyatl/lambdalabs-struts2-insurance:latest`

---

## Architecture

```
lambdalabs/
├── lambdalabs.py              # Main CLI app (4000+ lines) — LambdaTestingToolkit class
├── templates/
│   └── lambdalabs_infrastructure.yaml  # CloudFormation template (all AWS resources)
├── utils/
│   ├── __init__.py            # Exports: AWSManager, SSHKeyManager, LambdaPackageBuilder, SafetyManager, TokenManager
│   ├── aws_utils.py           # AWSManager — session, AMI detection, region selector
│   ├── ssh_utils.py           # SSHKeyManager — key generation, validation
│   ├── lambda_builder.py      # LambdaPackageBuilder — ZIP package creation
│   ├── safety_utils.py        # SafetyManager — disclaimers, confirmations, dry-run
│   ├── token_manager.py       # TokenManager — upload token via SSM Parameter Store
│   ├── enhanced_logging.py    # Rich console logging with security events
│   ├── network_security.py    # Dynamic IP detection, security group updates
│   └── preflight_checks.py    # Pre-deployment validation
├── config/
│   ├── settings.yaml          # Project settings (region, template, security flags)
│   └── output_preferences.py  # Verbosity levels, output format
├── docker/
│   ├── nginx.conf.template    # Nginx token validation config (reference only)
│   └── docker-compose.yml.template  # Compose template (reference only)
├── payloads/
│   ├── lambda/lambda_function.py  # Lambda payload (STS, IAM, S3, EC2 enumeration)
│   └── shells/shelljsp.jsp    # JSP web shell for Struts2 exploitation
├── tools/
│   ├── cleanup_all.sh         # Bash cleanup script
│   ├── synthetic_data_generator.py  # Fake financial/PII/config data for S3
│   ├── run_fresh.py           # Cache-clearing launcher
│   └── debug_s3_put.py        # S3 encryption debug tool
└── README.md                  # User-facing documentation
```

---

## Attack Chain (Simplified 4-Step Menu)

```
Option 1: Deploy & Prepare     → CloudFormation + Lambda packages + S3 data
Option 2: Execute Attack Chain  → Upload shell + steal creds + extract IAM + verify STS
Option 3: Escalate & Exfiltrate → Lambda privesc (iam:PassRole) + S3 drain
Option 4: Cleanup               → Delete stack + SSM token + local files
```

Advanced individual steps available as Options 11-19.

---

## Critical Constraints (SCP Restrictions)

The target AWS account has Service Control Policies that restrict certain operations. **Always respect these:**

| SCP Restriction | Impact | Solution in Code |
|----------------|--------|-----------------|
| `iam:CreateUser` denied | Cannot create IAM Users | Use IAM Roles instead (`DevTeamDeveloperRole`) |
| `ec2:ModifySubnetAttribute` denied | Cannot set `MapPublicIpOnLaunch` on subnets | Use `AssociatePublicIpAddress: true` on EC2 NetworkInterface |
| `ec2:RunInstances` with `gp2` volumes denied | Cannot use gp2 EBS volumes | Explicit `BlockDeviceMappings` with `VolumeType: gp3` |
| `s3:PutObject` with explicit `ServerSideEncryption` denied | Cannot specify SSE in PutObject calls | Remove `ServerSideEncryption` param; rely on bucket default encryption (`aws:kms`) |

### Key Rule: Never explicitly set `ServerSideEncryption` in `put_object()` calls. The bucket default encryption handles it.

---

## Upload Token Mechanism

Web shell uploads are protected by a per-deployment token:

1. **Generation:** `secrets.token_hex(32)` → 64-char hex (256-bit entropy)
2. **Storage:** AWS SSM Parameter Store as SecureString at `/lambdalabs/{stack-name}/upload-token`
3. **Injection:** EC2 UserData reads token from SSM, injects into Nginx config via Python
4. **Validation:** Nginx proxy validates `X-Upload-Token` header on POST requests
5. **Retrieval:** Toolkit fetches token from SSM before upload (deployer's AWS creds required)
6. **Cleanup:** Token deleted from SSM during Option 4 cleanup

**Files involved:** `utils/token_manager.py`, `lambdalabs.py` (deploy/upload/cleanup methods), `templates/lambdalabs_infrastructure.yaml` (UserData)

---

## Architect Mode Context

When planning changes:

- **CloudFormation template** is the single source of truth for AWS resources. All infrastructure changes go here.
- **The main app** (`lambdalabs.py`) is monolithic (~4000 lines). Consider the consolidated methods (`deploy_and_prepare`, `execute_attack_chain`, `escalate_and_exfiltrate`) when adding new attack phases.
- **SCP restrictions** are the #1 deployment blocker. Always check if a new AWS resource/action might be blocked.
- **Multi-user deployment** is a goal. Avoid hardcoded values, use `!Sub` with `${AWS::StackName}` for uniqueness.
- **Python 3.7+ compatibility** is required. Use `Optional[str]` not `str | None`.
- **Cost target:** ~$1.00/day (t3.medium for Cortex XDR agent support). Avoid expensive resource types.

---

## Code Mode Context

When implementing changes:

### File Modification Patterns

- **Adding a new utility:** Create in `utils/`, export in `utils/__init__.py`, import in `lambdalabs.py`
- **Adding a new attack phase:** Add method to `LambdaTestingToolkit` class, wire into `run()` menu loop
- **Changing AWS resources:** Edit `templates/lambdalabs_infrastructure.yaml`, update `tools/cleanup_all.sh`
- **Adding new menu option:** Update `show_main_menu()` and `run()` in `lambdalabs.py`

### Common Pitfalls

1. **Never use `ServerSideEncryption` in `put_object()` calls** — SCP blocks it
2. **Never use `MapPublicIpOnLaunch` on subnets** — SCP blocks `ec2:ModifySubnetAttribute`
3. **Never create IAM Users** — SCP blocks `iam:CreateUser`
4. **Always use `gp3` for EBS volumes** — SCP blocks `gp2`
5. **Heredocs in CloudFormation UserData** get indented by YAML — use `python3 -c` to write config files instead
6. **SSM `put_parameter` with `Tags` + `Overwrite=True`** throws `ValidationException` — create first, then tag separately
7. **`str | None` type hints** require Python 3.10+ — use `Optional[str]` from `typing`

### Key Methods in lambdalabs.py

| Method | Purpose |
|--------|---------|
| `deploy_and_prepare()` | Consolidated deploy + build + populate |
| `execute_attack_chain()` | Consolidated shell upload + cred theft + verify |
| `escalate_and_exfiltrate()` | Consolidated Lambda privesc + S3 drain |
| `deploy_infrastructure()` | CloudFormation stack creation with token |
| `_auto_select_template()` | Auto-selects default template (no prompt) |
| `_upload_via_struts2_vulnerability()` | Token-protected file upload |
| `_get_upload_token_for_deployment()` | Fetches token from SSM |
| `cleanup_deployment()` | Deletes stack + SSM token + local files |
| `populate_s3_buckets()` | Uploads synthetic data to S3 |

---

## Debug Mode Context

When troubleshooting:

### Common Deployment Failures

| Error | Cause | Fix |
|-------|-------|-----|
| "You must specify a region" | No `AWS_DEFAULT_REGION` configured | Toolkit now prompts for region selection |
| `iam:CreateUser` AccessDenied | SCP blocks IAM User creation | Already fixed — uses IAM Role instead |
| `ec2:ModifySubnetAttribute` AccessDenied | `MapPublicIpOnLaunch: true` on subnet | Already fixed — removed from subnet |
| `ec2:RunInstances` volume AccessDenied | Default gp2 volume type | Already fixed — explicit gp3 BlockDeviceMappings |
| `s3:PutObject` AccessDenied | Explicit `ServerSideEncryption` in API call | Already fixed — removed SSE param, bucket default handles it |
| Stack rollback | Check CloudFormation Events tab for the specific resource that failed |
| Web shell upload 403 | Missing or wrong upload token | Check SSM parameter exists, verify token retrieval |
| EC2 services not starting | UserData script failure | SSH into instance, check `/var/log/user-data.log` |

### Debug Tools

- `tools/debug_s3_put.py` — Tests S3 PutObject with different encryption methods
- `tools/cleanup_all.sh` — Manual cleanup of all AWS resources
- `tools/run_fresh.py` — Clears Python cache and re-runs toolkit
- CloudFormation console → Events tab → Shows exact resource creation failures
- `/var/log/user-data.log` on EC2 → Shows Docker/Nginx startup logs

### Checking Token Status

```bash
# List all LambdaLabs tokens in SSM
aws ssm describe-parameters --parameter-filters "Key=Name,Option=BeginsWith,Values=/lambdalabs/"

# Get a specific token (requires deployer credentials)
aws ssm get-parameter --name "/lambdalabs/{stack-name}/upload-token" --with-decryption
```

---

## Dependencies

```
boto3>=1.28.0
botocore>=1.31.0
requests>=2.31.0
python-dateutil>=2.8.2
rich>=13.0.0
```

---

## AWS Resources Created per Deployment

| Resource | Type | Notes |
|----------|------|-------|
| DevTeamDeveloperRole | IAM Role | Simulated developer identity (discoverable) |
| DevTeamGroupRole | IAM Role | Lambda execution role (escalation target) |
| DevTeamEC2Role | IAM Role | EC2 instance role (initial compromise) |
| DevTeamInstanceProfile | IAM Instance Profile | Attached to EC2 |
| LabVPC | VPC | 10.100.0.0/16 |
| LabPublicSubnet | Subnet | 10.100.1.0/24 |
| DevTeamSecurityGroup | Security Group | Ports 8080, 5005, 22 |
| DevTeamKeyPair | EC2 Key Pair | Auto-generated per deployment |
| DevTeamEC2Instance | EC2 Instance | t3.medium, gp3 volume, docker-compose |
| DataBucket | S3 Bucket | KMS encrypted, synthetic financial data |
| LogsBucket | S3 Bucket | KMS encrypted, synthetic log data |
| ConfigBucket | S3 Bucket | KMS encrypted, synthetic config/secrets |
| SSM Parameter | SSM SecureString | Upload token (created by Python, not CloudFormation) |
