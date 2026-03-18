# 🛡️ LambdaLabs - AWS Privilege Escalation Lab

[![Python 3.7+](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/downloads/)
[![AWS](https://img.shields.io/badge/AWS-Educational%20Lab-orange.svg)](https://aws.amazon.com/)
[![Cost](https://img.shields.io/badge/Cost-~$0.28%2Fday-green.svg)](https://github.com/scenelauncher/lamda_testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> ⚠️ **Educational Use Only**: Creates intentionally vulnerable AWS infrastructure. Use only in dedicated testing accounts.

**LambdaLabs** simulates a complete AWS privilege escalation attack chain - from web application exploitation to sensitive data theft. Perfect for learning cloud security, IAM misconfigurations, and attack detection.

## 📊 Attack Chain Overview

This lab demonstrates a realistic attack progression exploiting common AWS misconfigurations:

```
┌───────────────────────┐
│  🌐 WEB EXPLOITATION  │
│                       │    📍 **Weak Point**: Struts2 CVE-2017-5638
│   Struts2 App         │    🎯 **Goal**: Code execution via file upload
│   Port 8080           │
└───────────┬───────────┘
            │
            │ Upload malicious JSP shell
            │
            ▼
┌───────────────────────┐
│  🔐 CREDENTIAL ACCESS │
│                       │    📍 **Weak Point**: EC2 Metadata Service
│   EC2 Instance        │    🎯 **Goal**: Extract IAM role credentials
│   (Web Shell)         │
└───────────┬───────────┘
            │
            │ curl 169.254.169.254/latest/meta-data/iam/...
            │
            ▼
┌───────────────────────┐
│  ⚙️ LAMBDA ESCALATION │
│                       │    📍 **Weak Point**: iam:PassRole permission
│   Lambda Creation     │    🎯 **Goal**: Assume higher-privilege role
│   (Higher Role)       │
└───────────┬───────────┘
            │
            │ Create Lambda with DevTeam-Group-Role
            │ 
            ▼
┌───────────────────────┐
│  📁 DATA EXFILTRATION │
│                       │    📍 **Weak Point**: Overprivileged S3 access
│   S3 Buckets Access   │    🎯 **Goal**: Extract sensitive data
│   (Sensitive Data)    │
└───────────────────────┘
```

**Key Misconfigurations Exploited:**
- 🔴 **EC2 Role** has `lambda:CreateFunction` + `iam:PassRole`
- 🔴 **Lambda Role** has broad S3 and IAM permissions
- 🔴 **Security Groups** allow unrestricted application access
- 🔴 **Metadata Service** accessible from compromised application

## 🔐 Upload Token Protection

Since LambdaLabs is deployed as a shared demo environment, web shell uploads are protected by a **per-deployment token mechanism**:

```
┌─────────────────────────────────────────────────────────────┐
│  TOKEN LIFECYCLE                                            │
│                                                             │
│  1. Deploy (Option 1)                                       │
│     → Generates 256-bit random token                        │
│     → Stores in AWS SSM Parameter Store (SecureString)      │
│     → Injects into Nginx proxy on EC2 via UserData          │
│                                                             │
│  2. Upload (Option 4)                                       │
│     → Toolkit fetches token from SSM (deployer creds only)  │
│     → Sends X-Upload-Token header with curl request         │
│     → Nginx validates token → forwards to Struts2           │
│                                                             │
│  3. Unauthorized Upload Attempt                             │
│     → No token or wrong token → Nginx returns 403 Forbidden │
│                                                             │
│  4. Cleanup (Option 10)                                     │
│     → Token deleted from SSM Parameter Store                │
└─────────────────────────────────────────────────────────────┘
```

**Security Properties:**
- 🟢 **Per-deployment**: Fresh token generated for each CloudFormation stack
- 🟢 **Deployer-only access**: Stored as SSM SecureString — requires deployer's AWS credentials
- 🟢 **Not exposed in logs**: CloudFormation `NoEcho` parameter, KMS encryption
- 🟢 **Portal UI accessible**: Only POST (upload) requests require the token
- 🟢 **256-bit entropy**: Computationally infeasible to brute force

## 🚀 Quick Start

### ✅ Prerequisites Checklist

- [ ] **AWS Account**: Dedicated testing account (never production!)
- [ ] **AWS CLI**: Installed and configured (`aws configure`)
- [ ] **Python 3.7+**: With pip package manager
- [ ] **Git**: For cloning the repository
- [ ] **~$10/month budget**: For AWS resources during testing

### 📦 Installation (5 minutes)

1. **Clone and Enter Repository**
   ```bash
   git clone https://github.com/norsemen-local/lambdalabs.git
   cd lamdalabs
   ```

2. **Set Up Python Environment**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Verify AWS Configuration**
   ```bash
   aws sts get-caller-identity
   # Should return your AWS account ID and user info
   ```

### 🎯 Complete Attack Chain (15 minutes)

**Launch the toolkit and follow the guided menu:**

```bash
python3 lambdalabs.py
```

**Simplified 4-step flow (recommended):**

1. **[1] Deploy & Prepare** → Deploys infrastructure + builds Lambda packages + populates S3 data
2. **[2] Execute Attack Chain** → Uploads web shell + steals credentials + extracts IAM creds + verifies identity
3. **[3] Escalate & Exfiltrate** → Lambda privilege escalation + S3 data exfiltration
4. **[4] Cleanup** → Removes all AWS resources and local files

> 💡 **Advanced users**: Individual steps are available as options 11-19 for granular control.
9. **[10] Cleanup** → Removes all AWS resources

> 💡 **Pro Tip**: Each menu option includes built-in guidance and confirmations. The toolkit will automatically detect your IP address and configure security groups.

### 🧹 Essential Cleanup

**Always run cleanup when finished:**

```bash
# Option 1: Use menu option [10] in lambdalabs.py
# Option 2: Use cleanup script directly
bash tools/cleanup_all.sh
```

## 📄 License

MIT License - see LICENSE file for details.

---

**Remember**: This creates intentionally vulnerable infrastructure. Use responsibly in dedicated testing environments only.
