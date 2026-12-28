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

test('the blog feed can select links and images in rendered HTML', () => {
  const fromBlog = createRequire(require.resolve('@docusaurus/plugin-content-blog'));
  const {load} = fromBlog('cheerio');
  const $ = load('<div id="post"><a href="/docs">Docs</a><img src="/logo.svg"></div><a>Other</a>');
  const items = $('div#post a, div#post img');
  assert.deepEqual(items.toArray().map((node) => node.tagName), ['a', 'img']);
  assert.equal(items.first().text(), 'Docs');
});
