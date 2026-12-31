PWD := $(CURDIR)
GIT_VERSION := $(shell git describe --tags --match "v[0-9]*")
GIT_COMMIT := $(shell git rev-parse "HEAD^{commit}" 2>/dev/null)
BUILD_DATE := $(shell date -u +'%Y-%m-%dT%H:%M:%SZ')
GO_VERSION := $(shell go version | awk '{print $$3}')
VARMOR_PATH := cmd/varmor
CLASSIFIER_PATH := cmd/classifier

REGISTRY_AP ?= elkeid-ap-southeast-1.cr.volces.com
REGISTRY_DEV ?= elkeid-ap-southeast-1.cr.volces.com

NAMESPACE ?= varmor
NAMESPACE_DEV ?= varmor-test
REPO_AP = $(REGISTRY_AP)/$(NAMESPACE)
REPO_DEV = $(REGISTRY_DEV)/$(NAMESPACE_DEV)

VARMOR_IMAGE_NAME := varmor
VARMOR_IMAGE_TAG := $(shell VERSION=$(GIT_VERSION); echo $${VERSION%-*-*})
VARMOR_IMAGE_TAG_DEV := $(GIT_VERSION)
CLASSIFIER_IMAGE_NAME := classifier
CLASSIFIER_IMAGE_TAG := $(VARMOR_IMAGE_TAG)
CLASSIFIER_IMAGE_TAG_DEV := $(VARMOR_IMAGE_TAG_DEV)
PROXYINIT_IMAGE_NAME := proxyinit
PROXYINIT_IMAGE_TAG := v0.2
PROXY_IMAGE_NAME:= envoy
PROXY_IMAGE_TAG := v1.38-latest

VARMOR_IMAGE_AP ?= $(REPO_AP)/$(VARMOR_IMAGE_NAME):$(VARMOR_IMAGE_TAG)
VARMOR_IMAGE_DEV ?= $(REPO_DEV)/$(VARMOR_IMAGE_NAME):$(VARMOR_IMAGE_TAG_DEV)
CLASSIFIER_IMAGE_AP ?= $(REPO_AP)/$(CLASSIFIER_IMAGE_NAME):$(CLASSIFIER_IMAGE_TAG)
CLASSIFIER_IMAGE_DEV ?= $(REPO_DEV)/$(CLASSIFIER_IMAGE_NAME):$(CLASSIFIER_IMAGE_TAG_DEV)
PROXYINIT_IMAGE_AP ?= $(REPO_AP)/$(PROXYINIT_IMAGE_NAME):$(PROXYINIT_IMAGE_TAG)
PROXYINIT_IMAGE_DEV ?= $(REPO_DEV)/$(PROXYINIT_IMAGE_NAME):$(PROXYINIT_IMAGE_TAG)
PROXY_IMAGE_AP ?= $(REPO_AP)/$(PROXY_IMAGE_NAME):$(PROXY_IMAGE_TAG)
PROXY_IMAGE_DEV ?= $(REPO_DEV)/$(PROXY_IMAGE_NAME):$(PROXY_IMAGE_TAG)

CHART_APP_VERSION := $(VARMOR_IMAGE_TAG)
CHART_APP_VERSION_DEV := $(GIT_VERSION)
CHART_VERSION := $(shell echo $(CHART_APP_VERSION) | sed 's/^v//')
CHART_VERSION_DEV := $(shell echo $(CHART_APP_VERSION_DEV) | sed 's/^v//')

KERNEL_RELEASE = $(shell uname -r)
APPARMOR_ABI_NAME = kernel-$(KERNEL_RELEASE)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

ifeq (,$(shell which goimports))
$(shell go install golang.org/x/tools/cmd/goimports@latest)
GO_IMPORTS=$(shell which goimports)
else
GO_IMPORTS=$(shell which goimports)
endif

# Setting SHELL to bash allows bash commands to be executed by recipes.
# This is a requirement for 'setup-envtest.sh' in the test target.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

# go-get-tool will 'go get' any package $2 and install it to $1.
PROJECT_DIR := $(shell dirname $(abspath $(lastword $(MAKEFILE_LIST))))
define go-get-tool
@[ -f $(1) ] || { \
set -e ;\
TMP_DIR=$$(mktemp -d) ;\
cd $$TMP_DIR ;\
go mod init tmp ;\
echo "Downloading $(2)" ;\
GOBIN=$(PROJECT_DIR)/bin go install $(2) ;\
rm -rf $$TMP_DIR ;\
}
endef

# Download controller-gen locally if necessary.
CONTROLLER_GEN = $(shell pwd)/bin/controller-gen
controller-gen:
	$(call go-get-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen@v0.17.3)

# Download envtest-setup locally if necessary.
ENVTEST = $(shell pwd)/bin/setup-envtest
envtest:
	$(call go-get-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest@latest)


.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk commands is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)


##@ Development
.PHONY: generate-apparmor-abi
generate-apparmor-abi: ## Generate the AppArmor feature ABI of development environment. All policy must be developed and tested under this ABI.
	@echo "[+] Generate the AppArmor feature ABI of development environment."
	rm -rf config/apparmor.d/abi/*
	aa-features-abi -x -w config/apparmor.d/abi/$(APPARMOR_ABI_NAME)
	cp config/apparmor.d/abi/$(APPARMOR_ABI_NAME) config/apparmor.d/abi/varmor

.PHONY: manifests
manifests: controller-gen ## Generate CustomResourceDefinition objects.
	@echo "[+] Generate CustomResourceDefinition objects"
	$(CONTROLLER_GEN) crd paths="./apis/varmor/..." output:crd:artifacts:config=config/crds
	cp config/crds/* manifests/varmor/templates/crds/

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	@echo "[+] Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations."
	$(CONTROLLER_GEN) object:headerFile="scripts/boilerplate.go.txt" paths="./..."
	@echo "[+] Patch zz_generated.deepcopy.go to add custom deepcopy for SyscallRawRules"
	sed -i '/\tif in.SyscallRawRules != nil {/,/\t}/c\\tif in.SyscallRawRules != nil {\n\t\tin, out := &in.SyscallRawRules, &out.SyscallRawRules\n\t\t*out = make([]specs_go.LinuxSyscall, len(*in))\n\t\tlinuxSyscallDeepCopyInto(in, out)' apis/varmor/v1beta1/zz_generated.deepcopy.go

.PHONY: build-ebpf
build-ebpf: ## Generate the ebpf code and lib.
	@echo "[+] Generate the ebpf code and lib."
	make -C ./vArmor-ebpf generate-ebpf

.PHONY: copy-ebpf
copy-ebpf: ## Copy the ebpf code and lib.
	@echo "[+] Copy the ebpf code and lib."
	cp vArmor-ebpf/pkg/processtracer/bpf_bpfel.go pkg/processtracer
	cp vArmor-ebpf/pkg/processtracer/bpf_bpfel.o pkg/processtracer
	cp vArmor-ebpf/pkg/bpfenforcer/bpf_bpfel.go pkg/lsm/bpfenforcer
	cp vArmor-ebpf/pkg/bpfenforcer/bpf_bpfel.o pkg/lsm/bpfenforcer
	cp vArmor-ebpf/pkg/bpfenforcer/bpfloop_bpfel.go pkg/lsm/bpfenforcer
	cp vArmor-ebpf/pkg/bpfenforcer/bpfloop_bpfel.o pkg/lsm/bpfenforcer

.PHONY: fmt
fmt: ## Run go fmt against code.
	@echo "[+] Run go fmt against code."
	go fmt ./... && $(GO_IMPORTS) -w ./

.PHONY: vet
vet: ## Run go vet against code.
	@echo "[+] Run go vet against code."
	go vet ./...

.PHONY: test-unit
test-unit: ## Run unit tests.
	@echo "[+] Running unit tests."
	go test ./... -coverprofile coverage.out

# Exercise the exact parser and includes shipped in the dev image. The
# container has no policy management capability or host securityfs mount.
.PHONY: test-apparmor-image
test-apparmor-image: ## Check the packaged AppArmor compiler without loading policy.
	CGO_ENABLED=0 go test -c -o bin/apparmor.test ./pkg/lsm/apparmor
	docker run --rm --network none --cap-drop ALL --user 0:0 --entrypoint /bin/sh \
		-v "$(PWD)/bin/apparmor.test:/apparmor.test:ro" \
		-e VARMOR_TEST_APPARMOR_PARSER=/sbin/apparmor_parser \
		$(VARMOR_IMAGE_DEV) -ec 'cp -r /varmor/apparmor.d /etc/; \
			echo kernel-features=/etc/apparmor.d/abi/varmor >> /etc/apparmor/parser.conf; \
			exec /apparmor.test -test.v -test.run "^(TestCompile_RealParser|TestStore_RealParser)$$"'

.PHONY: test-networkproxy-integration
test-networkproxy-integration: ## Run local Envoy integration tests (requires ENVOY_BINARY).
	@test -n "$(ENVOY_BINARY)" || { echo "Set ENVOY_BINARY to an Envoy executable"; exit 1; }
	ENVOY_BINARY="$(ENVOY_BINARY)" go test -tags=envoyintegration -count=1 ./test/integration/networkproxy

.PHONY: test
test: manifests generate fmt verify-mozilla-bundle vet test-unit ## Run tests.


##@ Build
.PHONY: local
local: ## Build local binary.
	@echo "[+] Build local binary."
	go build -o bin/vArmor \
          -ldflags "-X 'k8s.io/client-go/pkg/version.gitVersion=${GIT_VERSION}' \
                    -X 'k8s.io/client-go/pkg/version.gitCommit=${GIT_COMMIT}' \
                    -X 'k8s.io/client-go/pkg/version.buildDate=${BUILD_DATE}' \
                    -X 'main.gitVersion=${GIT_VERSION}' \
                    -X 'main.gitCommit=${GIT_COMMIT}' \
                    -X 'main.buildDate=${BUILD_DATE}' \
                    -X 'main.goVersion=${GO_VERSION}'" \
          $(PWD)/$(VARMOR_PATH)

.PHONY: local-apparmor-parser
local-apparmor-parser: apparmor-revision ## Build and test a private AppArmor parser for the local agent.
	@./scripts/build-apparmor-parser.sh "$(APPARMOR_COMMIT)"

.PHONY: build
build: manifests generate update-mozilla-bundle build-ebpf copy-ebpf vet local ## Build local binary when apis or bpf code were modified.

.PHONY: docker-build
docker-build: docker-build-varmor-amd64 docker-build-varmor-arm64 docker-build-classifier-amd64 docker-build-classifier-arm64 ## Build container images. 

.PHONY: docker-build-dev
docker-build-dev: docker-build-varmor-amd64-dev docker-build-varmor-arm64-dev docker-build-classifier-amd64-dev docker-build-classifier-arm64-dev ## Build development images.

.PHONY: docker-build-dev-ci
docker-build-dev-ci: docker-save-ci-dev ## Build development images.


# Resolve the maintenance branch once per make invocation, even with -j.
# APPARMOR_COMMIT=<full SHA> reproduces a previous build without a lookup.
.PHONY: apparmor-revision
apparmor-revision:
ifndef APPARMOR_COMMIT
	$(eval APPARMOR_COMMIT := $(word 1,$(shell ref=$$(git ls-remote --exit-code \
		https://gitlab.com/apparmor/apparmor.git refs/heads/apparmor-3.1) && echo "$$ref")))
endif
	@[[ "$(APPARMOR_COMMIT)" =~ ^[0-9a-f]{40}$$ ]] || { echo "Expected a full AppArmor commit" >&2; exit 1; }
	@echo "[+] Using AppArmor $(APPARMOR_COMMIT)"

docker-build-varmor-amd64 docker-build-varmor-amd64-dev: ARCH := amd64
docker-build-varmor-arm64 docker-build-varmor-arm64-dev: ARCH := arm64
docker-build-varmor-amd64 docker-build-varmor-arm64: IMAGE := $(VARMOR_IMAGE_AP)
docker-build-varmor-amd64-dev docker-build-varmor-arm64-dev: IMAGE := $(VARMOR_IMAGE_DEV)
docker-build-varmor-amd64 docker-build-varmor-arm64 docker-build-varmor-amd64-dev docker-build-varmor-arm64-dev: apparmor-revision
	@docker buildx build --file $(PWD)/$(VARMOR_PATH)/Dockerfile \
		--tag $(IMAGE)-$(ARCH) --platform linux/$(ARCH) \
		--build-arg APPARMOR_COMMIT=$(APPARMOR_COMMIT) \
		--build-arg GITVERSION=$(GIT_VERSION) --build-arg GITCOMMIT=$(GIT_COMMIT) \
		--build-arg BUILDDATE=$(BUILD_DATE) --load .

docker-build-classifier-amd64:
	@echo "[+] Build classifier-amd64 image for the release version"
	@docker buildx build --file $(PWD)/$(CLASSIFIER_PATH)/Dockerfile --tag $(CLASSIFIER_IMAGE_AP)-amd64 --platform linux/amd64 --load .

docker-build-classifier-arm64:
	@echo "[+] Build classifier-arm64 image for the release version"
	@docker buildx build --file $(PWD)/$(CLASSIFIER_PATH)/Dockerfile --tag $(CLASSIFIER_IMAGE_AP)-arm64 --platform linux/arm64 --load .

docker-build-classifier-amd64-dev:
	@echo "[+] Build classifier-amd64 image for the development version"
	@docker buildx build --file $(PWD)/$(CLASSIFIER_PATH)/Dockerfile --tag $(CLASSIFIER_IMAGE_DEV)-amd64 --platform linux/amd64 --load .

docker-build-classifier-arm64-dev:
	@echo "[+] Build classifier-arm64 image for the development version"
	@docker buildx build --file $(PWD)/$(CLASSIFIER_PATH)/Dockerfile --tag $(CLASSIFIER_IMAGE_DEV)-arm64 --platform linux/arm64 --load .

docker-build-proxyinit:
	@echo "[+] Build proxyinit image"
	@docker buildx build --file $(PWD)/tools/proxyinit/Dockerfile --tag $(PROXYINIT_IMAGE_AP)-amd64 --platform linux/amd64 --load .
	@docker buildx build --file $(PWD)/tools/proxyinit/Dockerfile --tag $(PROXYINIT_IMAGE_AP)-arm64 --platform linux/arm64 --load .
	@docker buildx build --file $(PWD)/tools/proxyinit/Dockerfile --tag $(PROXYINIT_IMAGE_DEV)-amd64 --platform linux/amd64 --load .
	@docker buildx build --file $(PWD)/tools/proxyinit/Dockerfile --tag $(PROXYINIT_IMAGE_DEV)-arm64 --platform linux/arm64 --load .

docker-build-proxy:
	@echo "[+] Build custom envoy image"
	@docker buildx build --file $(PWD)/cmd/networkproxy/Dockerfile --tag $(PROXY_IMAGE_AP)-amd64 --platform linux/amd64 --load .
	@docker buildx build --file $(PWD)/cmd/networkproxy/Dockerfile --tag $(PROXY_IMAGE_AP)-arm64 --platform linux/arm64 --load .
	@docker buildx build --file $(PWD)/cmd/networkproxy/Dockerfile --tag $(PROXY_IMAGE_DEV)-amd64 --platform linux/amd64 --load .
	@docker buildx build --file $(PWD)/cmd/networkproxy/Dockerfile --tag $(PROXY_IMAGE_DEV)-arm64 --platform linux/arm64 --load .

docker-save-ci-dev: docker-build-varmor-amd64-dev docker-build-classifier-amd64-dev
	@docker tag  $(VARMOR_IMAGE_DEV)-amd64 $(VARMOR_IMAGE_DEV)
	@docker tag  $(CLASSIFIER_IMAGE_DEV)-amd64 $(CLASSIFIER_IMAGE_DEV)
	@echo "[+] Saving varmor-amd64 image to varmor-amd64.tar"
	@docker save $(VARMOR_IMAGE_DEV) -o varmor-amd64.tar
	@echo "[+] Saving classifier-amd64 image to classifier-amd64.tar"
	@docker save $(CLASSIFIER_IMAGE_DEV) -o classifier-amd64.tar


##@ Package
.PHONY: helm-package
helm-package: ## Package helm chart.
	helm package manifests/varmor --version $(CHART_VERSION) --app-version $(CHART_APP_VERSION)

helm-package-dev: ## Package helm chart for development.
	helm package manifests/varmor --version $(CHART_VERSION_DEV) --app-version $(CHART_APP_VERSION_DEV)

.PHONY: demo-package
demo-package: ## Package the demo resources.
	tar -C ../ -czf vArmor-test.tar.gz ./vArmor/config ./vArmor/test


##@ Push artifacts (Note: Logging in to the registry is required beforehand.)
.PHONY: push
push: ## Push images and chart to the public repository for release.
	docker push $(VARMOR_IMAGE_AP)-amd64
	@echo "----------------------------------------"
	docker push $(VARMOR_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(VARMOR_IMAGE_AP)
	@echo "----------------------------------------"
	docker manifest create $(VARMOR_IMAGE_AP) $(VARMOR_IMAGE_AP)-amd64 $(VARMOR_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	docker manifest push $(VARMOR_IMAGE_AP)
	@echo "----------------------------------------"
	docker push $(CLASSIFIER_IMAGE_AP)-amd64
	@echo "----------------------------------------"
	docker push $(CLASSIFIER_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(CLASSIFIER_IMAGE_AP)
	@echo "----------------------------------------"
	docker manifest create $(CLASSIFIER_IMAGE_AP) $(CLASSIFIER_IMAGE_AP)-amd64 $(CLASSIFIER_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	docker manifest push $(CLASSIFIER_IMAGE_AP)
	@echo "----------------------------------------"
	helm push varmor-$(CHART_VERSION).tgz oci://$(REPO_AP)

.PHONY: push-dev
push-dev: ## Push images and chart to the private repository for development.
	docker push $(VARMOR_IMAGE_DEV)-amd64
	@echo "----------------------------------------"
	docker push $(VARMOR_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(VARMOR_IMAGE_DEV)
	@echo "----------------------------------------"
	docker manifest create $(VARMOR_IMAGE_DEV) $(VARMOR_IMAGE_DEV)-amd64 $(VARMOR_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	docker manifest push $(VARMOR_IMAGE_DEV)
	@echo "----------------------------------------"
	docker push $(CLASSIFIER_IMAGE_DEV)-amd64
	@echo "----------------------------------------"
	docker push $(CLASSIFIER_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(CLASSIFIER_IMAGE_DEV)
	@echo "----------------------------------------"
	docker manifest create $(CLASSIFIER_IMAGE_DEV) $(CLASSIFIER_IMAGE_DEV)-amd64 $(CLASSIFIER_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	docker manifest push $(CLASSIFIER_IMAGE_DEV)
	@echo "----------------------------------------"
	helm push varmor-$(CHART_VERSION_DEV).tgz oci://$(REPO_DEV)

.PHONY: push-proxy-images
push-proxy-images: ## Push proxy images to the public repository for release.
	docker push $(PROXYINIT_IMAGE_AP)-amd64
	@echo "----------------------------------------"
	docker push $(PROXYINIT_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(PROXYINIT_IMAGE_AP)
	@echo "----------------------------------------"
	docker manifest create $(PROXYINIT_IMAGE_AP) $(PROXYINIT_IMAGE_AP)-amd64 $(PROXYINIT_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	docker manifest push $(PROXYINIT_IMAGE_AP)
	@echo "----------------------------------------"
	docker push $(PROXY_IMAGE_AP)-amd64
	@echo "----------------------------------------"
	docker push $(PROXY_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(PROXY_IMAGE_AP)
	@echo "----------------------------------------"
	docker manifest create $(PROXY_IMAGE_AP) $(PROXY_IMAGE_AP)-amd64 $(PROXY_IMAGE_AP)-arm64
	@echo "----------------------------------------"
	docker manifest push $(PROXY_IMAGE_AP)
	@echo "----------------------------------------"

.PHONY: push-proxy-images-dev
push-proxy-images-dev: ## Push proxy images to the private repository for development.
	docker push $(PROXYINIT_IMAGE_DEV)-amd64
	@echo "----------------------------------------"
	docker push $(PROXYINIT_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(PROXYINIT_IMAGE_DEV)
	@echo "----------------------------------------"
	docker manifest create $(PROXYINIT_IMAGE_DEV) $(PROXYINIT_IMAGE_DEV)-amd64 $(PROXYINIT_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	docker manifest push $(PROXYINIT_IMAGE_DEV)
	@echo "----------------------------------------"
	docker push $(PROXY_IMAGE_DEV)-amd64
	@echo "----------------------------------------"
	docker push $(PROXY_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	-docker manifest rm $(PROXY_IMAGE_DEV)
	@echo "----------------------------------------"
	docker manifest create $(PROXY_IMAGE_DEV) $(PROXY_IMAGE_DEV)-amd64 $(PROXY_IMAGE_DEV)-arm64
	@echo "----------------------------------------"
	docker manifest push $(PROXY_IMAGE_DEV)


##@ MITM Certificate Bundle

# Location of the embedded Mozilla CA bundle consumed by the MITM
# package via go:embed. Regenerated in-place so that go:embed picks up
# the new content at the next go build.
MOZILLA_BUNDLE_PATH  ?= internal/networkproxy/mitm/certs/mozilla.pem
MOZILLA_BUNDLE_URL   ?= https://curl.se/ca/cacert.pem
MOZILLA_BUNDLE_SHA   ?= https://curl.se/ca/cacert.pem.sha256

# Set SKIP_MOZILLA_BUNDLE_UPDATE=1 to keep the vendored bundle unchanged
# (offline builds, air-gapped CI, reproducibility pinning).
SKIP_MOZILLA_BUNDLE_UPDATE ?=

.PHONY: update-mozilla-bundle
update-mozilla-bundle: ## Refresh the embedded Mozilla CA bundle used by the MITM package.
ifeq ($(strip $(SKIP_MOZILLA_BUNDLE_UPDATE)),)
	@echo "[+] Refreshing Mozilla CA bundle from $(MOZILLA_BUNDLE_URL)"
	@set -eu; \
	 tmpdir=$$(mktemp -d); \
	 bundle_tmp=""; \
	 checksum_tmp=""; \
	 trap 'rm -rf "$$tmpdir"; [ -z "$$bundle_tmp" ] || rm -f "$$bundle_tmp"; [ -z "$$checksum_tmp" ] || rm -f "$$checksum_tmp"' EXIT HUP INT TERM; \
	 curl -fsSL --retry 3 --retry-delay 2 -o "$$tmpdir/cacert.pem"        "$(MOZILLA_BUNDLE_URL)"; \
	 curl -fsSL --retry 3 --retry-delay 2 -o "$$tmpdir/cacert.pem.sha256" "$(MOZILLA_BUNDLE_SHA)"; \
	 ( cd "$$tmpdir" && sha256sum -c cacert.pem.sha256 ); \
	 bundle_tmp=$$(mktemp "$(MOZILLA_BUNDLE_PATH).tmp.XXXXXX"); \
	 checksum_tmp=$$(mktemp "$(MOZILLA_BUNDLE_PATH).sha256.tmp.XXXXXX"); \
	 install -m 0644 "$$tmpdir/cacert.pem" "$$bundle_tmp"; \
	 expected_line=$$(sed -n '1p' "$$tmpdir/cacert.pem.sha256"); \
	 expected_sha=$${expected_line%% *}; \
	 actual_line=$$(sha256sum "$$bundle_tmp"); \
	 actual_sha=$${actual_line%% *}; \
	 if [ "$$actual_sha" != "$$expected_sha" ]; then \
	   echo "[-] Installed Mozilla CA bundle does not match the published SHA-256" >&2; \
	   exit 1; \
	 fi; \
	 printf '%s\n' "$$actual_sha" > "$$checksum_tmp"; \
	 chmod 0644 "$$checksum_tmp"; \
	 mv "$$bundle_tmp" "$(MOZILLA_BUNDLE_PATH)"; \
	 bundle_tmp=""; \
	 mv "$$checksum_tmp" "$(MOZILLA_BUNDLE_PATH).sha256"; \
	 checksum_tmp=""; \
	 echo "[+] Updated $(MOZILLA_BUNDLE_PATH)"
else
	@echo "[=] SKIP_MOZILLA_BUNDLE_UPDATE set, keeping existing $(MOZILLA_BUNDLE_PATH)"
endif
	@$(MAKE) --no-print-directory verify-mozilla-bundle

.PHONY: verify-mozilla-bundle
verify-mozilla-bundle: ## Verify the embedded Mozilla CA bundle against its vendored SHA-256.
	@set -eu; \
	 checksum_path="$(MOZILLA_BUNDLE_PATH).sha256"; \
	 if [ ! -s "$(MOZILLA_BUNDLE_PATH)" ]; then \
	   echo "[-] Mozilla CA bundle is missing or empty: $(MOZILLA_BUNDLE_PATH)" >&2; \
	   exit 1; \
	 fi; \
	 if [ ! -s "$$checksum_path" ]; then \
	   echo "[-] Mozilla CA bundle checksum is missing or empty: $$checksum_path" >&2; \
	   exit 1; \
	 fi; \
	 expected_sha=$$(cat "$$checksum_path"); \
	 case "$$expected_sha" in \
	   *[!0-9a-f]*|'') echo "[-] Invalid SHA-256 in $$checksum_path" >&2; exit 1 ;; \
	 esac; \
	 if [ "$${#expected_sha}" -ne 64 ]; then \
	   echo "[-] Invalid SHA-256 length in $$checksum_path" >&2; \
	   exit 1; \
	 fi; \
	 actual_line=$$(sha256sum "$(MOZILLA_BUNDLE_PATH)"); \
	 actual_sha=$${actual_line%% *}; \
	 if [ "$$actual_sha" != "$$expected_sha" ]; then \
	   echo "[-] Mozilla CA bundle SHA-256 mismatch" >&2; \
	   echo "    expected: $$expected_sha" >&2; \
	   echo "    actual:   $$actual_sha" >&2; \
	   exit 1; \
	 fi; \
	 echo "[+] Verified $(MOZILLA_BUNDLE_PATH) ($$actual_sha)"
