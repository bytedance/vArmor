---
slug: /guides/development
sidebar_position: 5
description: How to set up a local development environment.
---

# Development

### 1. Build vArmor

Run `make build` for the first build and after changing CRDs or eBPF code. For Go-only changes, run `make local`.

### 2. Prepare the local AppArmor parser

Skip this step for the Manager or a host with AppArmor disabled. On an AppArmor host the Agent checks for `--profile-bundle` at startup, even when no policy currently selects AppArmor. The stock parser lacks this option.

Install the build prerequisites, then run the build as your regular user. On Debian or Ubuntu, use the following commands.

```bash
sudo apt-get install git build-essential autoconf autoconf-archive automake libtool pkg-config bison flex libfl-dev gperf
make local-apparmor-parser
```

The target fetches the official `apparmor-3.1` revision, applies the image patch and runs offline policy tests. It keeps the parser, configuration, includes and vArmor ABI in `bin/apparmor/`. It leaves the system parser and configuration unchanged. Rebuild after changing the patch or ABI. To reproduce an image build, pass `APPARMOR_COMMIT=<full SHA>` from the image's `/varmor/apparmor.commit`.

### 3. Prepare a disposable test cluster

Check the current kubectl context and ensure the `varmor` namespace exists. The script requires `jq`. It deletes and recreates the vArmor CRDs and RBAC resources, which removes existing custom resources. It writes two local kubeconfig files.

```bash
kubectl config current-context
./scripts/deploy-resources.sh test
```

### 4. Run the Manager and Agent in separate terminals

```bash
sudo ./bin/vArmor -kubeconfig=./varmor-manager.kubeconfig -v 3
```

Run the Agent from a trusted checkout on a test node. Set PATH after sudo so the Agent finds the private parser. The Agent still writes policy files to `/etc/apparmor.d` and changes the host kernel's policy.

```bash
sudo env PATH="$PWD/bin/apparmor:/usr/sbin:/usr/bin:/sbin:/bin" \
  ./bin/vArmor -agent -kubeconfig=./varmor-agent.kubeconfig -v 3
```
