# Build Multi-Arch Docker Image — LambdaLabs Struts2 Insurance Portal

## Problem
The image `mickeyatl/lambdalabs-struts2-insurance:latest` was built for ARM only.
The EC2 instance (`t2.micro`) is x86_64/amd64, so Docker fails with:
`no matching manifest for linux/amd64 in the manifest list entries`

## Solution
Rebuild the image with multi-arch support (amd64 + arm64) and push to Docker Hub.

---

## Prerequisites
- Docker with buildx support (Docker Desktop or Docker Engine 19.03+)
- Docker Hub login for `mickeyatl` account
- Good network connection (NOT behind corporate VPN that throttles Docker Hub)

## Steps

### 1. Copy these files to the build machine
You need these 5 files in the same directory:
```
Dockerfile
struts2-s2-067.war          (6.4MB)
insurance_theme.css         (4.2KB)
insurance_enhancements.js   (8.5KB)
lambdalabs-insurance-init.sh (2.2KB)
```

All files are located in: `lambdalabs/docker/build/`

### 2. Login to Docker Hub
```bash
docker login -u mickeyatl
```

### 3. Create a buildx builder (if needed)
```bash
docker buildx create --name multiarch --use 2>/dev/null || docker buildx use multiarch
docker buildx inspect --bootstrap
```

### 4. Build and push multi-arch image
```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t mickeyatl/lambdalabs-struts2-insurance:latest \
  --push \
  .
```

### 5. Verify the manifest
```bash
docker manifest inspect mickeyatl/lambdalabs-struts2-insurance:latest
```

You should see BOTH architectures:
```json
{
  "manifests": [
    { "platform": { "architecture": "amd64", "os": "linux" } },
    { "platform": { "architecture": "arm64", "os": "linux" } }
  ]
}
```

### 6. Redeploy LambdaLabs
Back on your main machine:
```bash
cd lambdalabs
python3 lambdalabs.py   # Option 4 (Cleanup old deployment)
python3 lambdalabs.py   # Option 1 (Deploy & Prepare)
python3 lambdalabs.py   # Option 2 (Execute Attack Chain)
```

---

## Alternative: GitHub Actions (if you have a GitHub repo)

Create `.github/workflows/docker-build.yml`:

```yaml
name: Build Multi-Arch Docker Image
on:
  workflow_dispatch:

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - uses: docker/setup-qemu-action@v3
      
      - uses: docker/setup-buildx-action@v3
      
      - uses: docker/login-action@v3
        with:
          username: mickeyatl
          password: ${{ secrets.DOCKERHUB_TOKEN }}
      
      - uses: docker/build-push-action@v5
        with:
          context: lambdalabs/docker/build
          platforms: linux/amd64,linux/arm64
          push: true
          tags: mickeyatl/lambdalabs-struts2-insurance:latest
```

Then add `DOCKERHUB_TOKEN` as a repository secret and trigger the workflow.

---

## Alternative: Quick Fix on EC2 (no rebuild needed)

If you can't rebuild the image, SSH into the EC2 instance and manually fix it:

```bash
# SSH into the instance
ssh -i lambdalabs/.ssh/<KEY_FILE> ec2-user@ec2-18-204-229-87.compute-1.amazonaws.com

# Install QEMU for ARM emulation
sudo docker run --privileged --rm tonistiigi/binfmt --install arm64

# Edit docker-compose to force ARM platform for the struts2 app
sudo sed -i '/image: mickeyatl\/lambdalabs-struts2-insurance:latest/a\      platform: linux/arm64' /opt/lambdalabs/docker-compose.yml

# Start the stack
cd /opt/lambdalabs
sudo docker-compose up -d

# Wait and verify
sleep 60
sudo docker ps
curl -s http://localhost:8080/health
```

⚠️ Note: QEMU emulation is slower than native. The multi-arch rebuild is the proper fix.
