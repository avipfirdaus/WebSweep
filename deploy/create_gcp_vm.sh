#!/usr/bin/env bash
# Run this script in Google Cloud Shell to create the GCP Compute Engine VM + Firewall rule.
# Usage:
#   bash deploy/create_gcp_vm.sh --free    # Always Free $0 (e2-micro, us-central1-a)
#   bash deploy/create_gcp_vm.sh --trial   # $0 with Free Trial credit (e2-medium, asia-southeast1-b)

set -euo pipefail

MODE="${1:---free}"
VM_NAME="websweep-vm"

if [ "${MODE}" = "--trial" ]; then
  ZONE="asia-southeast1-b"
  MACHINE="e2-medium"
  DISK_TYPE="pd-balanced"
  echo "Creating e2-medium VM in ${ZONE} (Full Stack optimal, uses Free Trial credits)..."
else
  ZONE="us-central1-a"
  MACHINE="e2-micro"
  DISK_TYPE="pd-standard"
  echo "Creating e2-micro Always Free ($0) VM in ${ZONE}..."
fi

gcloud compute instances create "${VM_NAME}" \
  --zone="${ZONE}" \
  --machine-type="${MACHINE}" \
  --image-family=ubuntu-2404-lts-amd64 \
  --image-project=ubuntu-os-cloud \
  --boot-disk-size=30GB \
  --boot-disk-type="${DISK_TYPE}" \
  --tags=websweep-web

gcloud compute firewall-rules create allow-websweep-8000 \
  --allow=tcp:8000 \
  --target-tags=websweep-web || true

echo ""
echo "VM ${VM_NAME} created in ${ZONE}!"
echo "Next step — SSH into the VM and run setup:"
echo "  gcloud compute ssh ${VM_NAME} --zone=${ZONE}"
echo "  git clone https://github.com/avipfirdaus/WebSweep.git && cd WebSweep && bash deploy/gcp_setup.sh"
