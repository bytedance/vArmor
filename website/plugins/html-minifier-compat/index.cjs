// Copyright 2026 vArmor Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

const swc = require('@swc/html');

// Docusaurus and html-webpack-plugin expect minify(html, options) to return
// a string or a promise of one. Preserve React's hydration markers and text.
exports.minify = async function minify(html, options = {}) {
  const {code, errors} = await swc.minify(html, {
    removeComments: options.removeComments === true,
    collapseWhitespaces: options.collapseWhitespace ? 'conservative' : 'none',
    minifyJs: options.minifyJS === true,
    minifyCss: false,
    minifyJson: false,
    tagOmission: false,
    quotes: true,
    normalizeAttributes: false,
    removeEmptyAttributes: false,
    removeRedundantAttributes: 'none',
    sortSpaceSeparatedAttributeValues: false,
    sortAttributes: false,
  });
  if (errors?.length) {
    throw new Error(errors.map(error => error.message).join('\n'));
  }
  return code;
};
