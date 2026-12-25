#!/bin/bash
SOURCE_REGION=ap-southeast-1
TARGET_REGION=cn-beijing
NAMESPACE=varmor-test
VERSION=""
PROXYINIT_IMAGE="proxyinit:v0.2"
ENVOY_IMAGE="envoy:v1.38-latest"

usage() {
    echo "Usage: sync-artifacts.sh --version VERSION [options]

Settings:
    -v, --version VERSION: The tag for varmor and classifier, and the chart version.
    Proxy images always use $PROXYINIT_IMAGE and $ENVOY_IMAGE.

Options:
    -s, --source_region REGION: The source region of the repo where you want to sync from. Default: ap-southeast-1
    -t, --target_region REGION: The target region of the repo where you want to sync to. Default: cn-beijing
    -n, --namespace NAMESPACE: The namespace where the artifacts are located in the repo. Default: varmor-test
    -p, --pull: Whether to pull artifacts from the source repo or just use the local artifacts. Default: false
    -c, --clean: Clean the local artifacts."
}

clean() {
    for image_id in $(docker images | grep $NAMESPACE | awk '{print $2}')
    do
        echo "[+] Delete $image_id"
        docker rmi -f $image_id;
    done
}

### main
pull=false
while [[ "$1" =~ ^- && ! "$1" == "--" ]]; do
    case "$1" in
        -s | --source_region )
            SOURCE_REGION=$2
            shift
            ;;
        -t | --target_region )
            TARGET_REGION=$2
            shift
            ;;
        -n | --namespace )
            NAMESPACE=$2
            shift
            ;;
        -v | --version )
            VERSION=$2
            shift
            ;;
        -p | --pull )
            pull=true
            ;;
        -c | --clean )
            clean
            exit 0
            ;;
        -h | --help )
            usage
            exit 0
    esac
    shift
done

if [[ -z $VERSION ]]; then
    usage
    exit 1
fi

echo "[+] Please confirm the configurations:
* Source Region: $SOURCE_REGION 
* Target Region: $TARGET_REGION
* Namespace: $NAMESPACE
* Version: $VERSION
* Proxy images: $PROXYINIT_IMAGE, $ENVOY_IMAGE
* Pull artifacts from the source repo: $pull"

echo ""
read -p "[+] Continue (y/n)? " choice
echo ""
case "$choice" in 
  y|Y ) echo "[+] Start sync...";;
  n|N ) exit 1;;
  * ) exit 1;;
esac

set -e

source_repo="elkeid-$SOURCE_REGION.cr.volces.com/$NAMESPACE"
target_repo="elkeid-$TARGET_REGION.cr.volces.com/$NAMESPACE"
images=("varmor:$VERSION" "classifier:$VERSION" "$PROXYINIT_IMAGE" "$ENVOY_IMAGE")

if [[ $pull == true ]]; then
    for image in "${images[@]}"; do
        for arch in amd64 arm64; do
            docker pull --platform "linux/$arch" "$source_repo/$image-$arch"
        done
    done
    helm pull "oci://$source_repo/varmor" --version "${VERSION#v}"
fi

for image in "${images[@]}"; do
    echo "[+] Push $image"
    target="$target_repo/$image"
    for arch in amd64 arm64; do
        docker tag "$source_repo/$image-$arch" "$target-$arch"
        docker push "$target-$arch"
    done

    # The local manifest list may not exist on the first run.
    docker manifest rm "$target" 2>/dev/null || true
    docker manifest create "$target" "$target-amd64" "$target-arm64"
    docker manifest push "$target"
done

echo "[+] Push chart"
helm push "varmor-${VERSION#v}.tgz" "oci://$target_repo"
