// Copyright 2025 vArmor Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package apm provides the functions to operate the ArmorProfileModel object
package apm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/go-logr/logr"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorutils "github.com/bytedance/vArmor/internal/utils"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
)

func RetrieveArmorProfileModel(
	varmorInterface varmorinterface.CrdV1beta1Interface,
	namespace, name string,
	createNew bool,
	logger logr.Logger) (*varmor.ArmorProfileModel, error) {

	apm, err := varmorInterface.ArmorProfileModels(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		if k8errors.IsNotFound(err) && createNew {
			// Create a new ArmorProfileModel object
			a := varmor.ArmorProfileModel{}
			a.Name = name
			a.Namespace = namespace
			a.StorageType = varmor.StorageTypeCRDInternal
			return varmorInterface.ArmorProfileModels(namespace).Create(context.Background(), &a, metav1.CreateOptions{})
		}
		return nil, err
	}

	// Load behavior data and profile of the ArmorProfileModel object from the local file
	if apm.StorageType != varmor.StorageTypeCRDInternal {
		if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
			return nil, fmt.Errorf("invalid model file name %q", name)
		}

		fileName := path.Join(varmorconfig.ArmorProfileModelDataDirectory, name)
		data, err := os.ReadFile(fileName)
		if err != nil {
			return nil, fmt.Errorf("read model %s: %w", fileName, err)
		}

		a := varmor.ArmorProfileModel{}
		err = json.Unmarshal(data, &a)
		if err != nil {
			return nil, fmt.Errorf("decode model %s: %w", fileName, err)
		}
		apm.Data = a.Data
	}

	return apm, nil
}

func UpdateArmorProfileModel(varmorInterface varmorinterface.CrdV1beta1Interface, apm *varmor.ArmorProfileModel) (*varmor.ArmorProfileModel, error) {
	var regain bool
	var err error

	update := func() (e error) {
		if regain {
			a, e := varmorInterface.ArmorProfileModels(apm.Namespace).Get(context.Background(), apm.Name, metav1.GetOptions{})
			if e != nil {
				if k8errors.IsNotFound(e) {
					err = e
					return nil
				}
				return e
			}
			apm.ResourceVersion = a.ResourceVersion
		}

		a, e := varmorInterface.ArmorProfileModels(apm.Namespace).Update(context.Background(), apm, metav1.UpdateOptions{})
		if e == nil {
			apm = a
		} else {
			if k8errors.IsRequestEntityTooLargeError(e) {
				err = e
				return nil
			}
		}
		return e
	}
	e := retry.RetryOnConflict(retry.DefaultRetry, update)
	if e == nil {
		return apm, err
	} else {
		return apm, e
	}
}

func PersistArmorProfileModel(varmorInterface varmorinterface.CrdV1beta1Interface, apm *varmor.ArmorProfileModel, logger logr.Logger) (*varmor.ArmorProfileModel, error) {
	if apm.StorageType == varmor.StorageTypeCRDInternal {
		apm, err := UpdateArmorProfileModel(varmorInterface, apm)
		if err == nil {
			return apm, nil
		}

		if !varmorutils.IsRequestSizeError(err) {
			return nil, err
		}
	}

	// Persist the object into the backend storage
	fileName := path.Join(varmorconfig.ArmorProfileModelDataDirectory, apm.Name)
	logger.Info("Persist the data into a local file because the data is too large to store into an ArmorProfileModel object",
		"namespace", apm.Namespace, "name", apm.Name, "path", fileName)
	jsonData, err := json.MarshalIndent(apm, "", "  ")
	if err != nil {
		return nil, err
	}
	// Readers must always see a complete model, including after a short write or a full disk.
	file, err := os.CreateTemp(varmorconfig.ArmorProfileModelDataDirectory, ".model-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(jsonData); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(file.Name(), fileName); err != nil {
		return nil, err
	}

	metadata := *apm
	metadata.Data = varmor.ArmorProfileModelData{}
	metadata.StorageType = varmor.StorageTypeLocalDisk
	saved, err := UpdateArmorProfileModel(varmorInterface, &metadata)
	if err != nil {
		return nil, err
	}
	saved.Data = apm.Data
	return saved, nil
}
