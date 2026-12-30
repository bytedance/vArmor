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

const assert = require('node:assert/strict');
const {createRequire} = require('node:module');
const test = require('node:test');

test('both HTML consumers resolve the SWC adapter after a clean install', () => {
  for (const name of ['@docusaurus/bundler', 'html-webpack-plugin']) {
    const fromConsumer = createRequire(require.resolve(name));
    assert.equal(fromConsumer.resolve('html-minifier-terser'), require.resolve('./index.cjs'));
  }
});

test('Docusaurus preserves React markers, whitespace and localized anchors', async () => {
  const {getHtmlMinifier} = require('@docusaurus/bundler');
  const minifier = await getHtmlMinifier({type: 'terser'});
  const body = '<a class="b a " href="#配置" data-id="">配置<!-- --> 与验证</a>';
  const html = '<!doctype html><html><head></head><body>' + body +
    '<script>window.test = 2 + 2;</script></body></html>';
  const {code} = await minifier.minify(html);
  assert.ok(code.includes(body));
  assert.match(code, /<script>window\.test=4;?<\/script>/);
});
