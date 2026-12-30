---
slug: /guides/development
sidebar_position: 5
description: 如何设置本地开发环境。
---

# 本地开发

### 1. 编译 vArmor

首次编译或修改 CRD、eBPF 代码后运行 `make build`。只修改 Go 代码时运行 `make local`。

### 2. 准备本地 AppArmor parser

只运行 Manager 或宿主机未启用 AppArmor 时可跳过此步。启用 AppArmor 的节点即使尚无策略使用 AppArmor，Agent 启动时也会检查 `--profile-bundle`。系统原版 parser 不支持该选项。

安装编译依赖后，以普通用户身份构建。在 Debian 或 Ubuntu 上执行以下命令。

```bash
sudo apt-get install git build-essential autoconf autoconf-archive automake libtool pkg-config bison flex libfl-dev gperf
make local-apparmor-parser
```

该目标从官方 `apparmor-3.1` 分支获取源码，应用镜像使用的补丁并运行离线策略测试。parser、配置、include 和 vArmor ABI 均放在 `bin/apparmor/`，系统 parser 和配置保持不变。修改补丁或 ABI 后请重新构建。要复现某个镜像的构建，可读取镜像的 `/varmor/apparmor.commit`，向 make 传入 `APPARMOR_COMMIT=<完整 SHA>`。

### 3. 准备可重建的测试集群

核对 kubectl 当前上下文，确保 `varmor` 命名空间已存在。以下脚本依赖 `jq`，会删除并重建 vArmor 的 CRD 和 RBAC 资源，已有自定义资源也会被删除。脚本会在本地生成两份 kubeconfig 文件。

```bash
kubectl config current-context
./scripts/deploy-resources.sh test
```

### 4. 在两个终端分别运行 Manager 和 Agent

```bash
sudo ./bin/vArmor -kubeconfig=./varmor-manager.kubeconfig -v 3
```

请在测试节点上从可信的源码目录启动 Agent。在 sudo 之后设置 PATH，让 Agent 使用本地构建的 parser。Agent 仍会将策略文件写入 `/etc/apparmor.d`，并修改宿主机内核策略。

```bash
sudo env PATH="$PWD/bin/apparmor:/usr/sbin:/usr/bin:/sbin:/bin" \
  ./bin/vArmor -agent -kubeconfig=./varmor-agent.kubeconfig -v 3
```
