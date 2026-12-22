// Standalone bulk plugin management checks: node --test tests/plugin-management.js
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../assets/js/plugin-management.js'), 'utf8');

test('posts the action and read-back to admin-ajax despite the named action control', async () => {
	const endpoint = 'https://host.example/wp-admin/admin-ajax.php';
	const progress = {};
	const results = { items: [], replaceChildren() { this.items = []; }, append(item) { this.items.push(item); } };
	const actionControl = { value: 'stuh_manage_client_plugin' };
	const calls = [];
	let submit;
	const form = {
		action: actionControl,
		getAttribute: name => name === 'action' ? endpoint : null,
		elements: { namedItem: () => null },
		reportValidity: () => true,
		querySelector: selector => ({
			'.stuh-plugin-progress': progress,
			'.stuh-plugin-results': results
		}[selector]),
		querySelectorAll: selector => selector === 'button[type="submit"]'
			? [{}]
			: [{ value: 'site-1', checked: true, dataset: { site: 'Example' } }],
		addEventListener: (_, handler) => { submit = handler; }
	};
	vm.runInNewContext(source, {
		document: { querySelectorAll: selector => selector === '.stuh-plugin-management' ? [form] : [], createElement: () => ({}) },
		stuhPluginManagement: { done: 'Finished' },
		URLSearchParams,
		FormData: class {
			*[Symbol.iterator]() {
				yield ['action', actionControl.value];
				yield ['operation', 'deactivate'];
			}
		},
		fetch: async (url, { body }) => {
			calls.push([url, body.get('action'), body.get('verify')]);
			if (!body.has('verify')) {
				return { json: async () => { throw new SyntaxError('Non-JSON response'); } };
			}
			return { json: async () => ({ data: { message: 'Live status: inactive' } }) };
		}
	});

	await submit({ preventDefault() {} });
	assert.deepEqual(calls, [
		[endpoint, actionControl.value, null],
		[endpoint, actionControl.value, '1']
	]);
	assert.equal(results.items[0].textContent, 'Example: Live status: inactive');
});

test('tries alternate WordPress.org icons and retains the placeholder until an image loads', () => {
		const handlers = {};
		const placeholder = { hidden: false };
		const image = {
			dataset: { stuhWpPluginIcon: 'example-plugin' },
			previousElementSibling: placeholder,
			hidden: true,
			addEventListener: (event, handler) => { handlers[event] = handler; }
		};
		vm.runInNewContext(source, {
			document: { querySelectorAll: selector => selector === '[data-stuh-wp-plugin-icon]' ? [image] : [] }
		});

		assert.equal(image.src, 'https://ps.w.org/example-plugin/assets/icon-128x128.png');
		handlers.error();
		assert.equal(image.src, 'https://ps.w.org/example-plugin/assets/icon-128x128.jpg');
		assert.equal(placeholder.hidden, false);
		handlers.load();
		assert.equal(placeholder.hidden, true);
		assert.equal(image.hidden, false);
});

test('a site row targets its own plugin and enables uninstall only after confirmed deactivation', async () => {
			const button = {};
			const progress = {};
			const activeCell = { textContent: 'Yes' };
			const operation = { value: 'deactivate' };
			const client = { value: 'site-1', dataset: { site: 'Example' } };
			const calls = [];
			let submit;
			const form = {
				getAttribute: () => '/wp-admin/admin-ajax.php',
				elements: { namedItem: name => ({ client_id: client, operation }[name]) },
				reportValidity: () => true,
				querySelectorAll: selector => selector === 'button[type="submit"]' ? [button] : [],
				querySelector: selector => ({
					'.stuh-plugin-progress': progress,
					'.stuh-plugin-results': { replaceChildren() {}, append() {} },
					'button[type="submit"]:not([value="verify"])': button
				}[selector]),
				closest: () => ({ querySelector: () => activeCell }),
				addEventListener: (_, handler) => { submit = handler; }
			};
			vm.runInNewContext(source, {
				document: { querySelectorAll: selector => selector === '.stuh-plugin-management' ? [form] : [], createElement: () => ({}) },
				stuhPluginManagement: { remove: 'Uninstall', inactive: 'No' },
				window: { confirm: () => false },
				URLSearchParams,
				FormData: class {
					*[Symbol.iterator]() {
						yield ['operation', operation.value];
						yield ['file', 'example/main.php'];
					}
				},
				fetch: async (_, { body }) => {
					calls.push([body.get('client_id'), body.get('file'), body.get('operation')]);
					return { json: async () => ({ data: { message: 'Completed', active: false } }) };
				}
			});

			await submit({ preventDefault() {} });
			assert.deepEqual(calls, [['site-1', 'example/main.php', 'deactivate']]);
			assert.equal(activeCell.textContent, 'No');
			assert.equal(button.textContent, 'Uninstall');
			assert.equal(operation.value, 'uninstall');
			await submit({ preventDefault() {} });
			assert.equal(calls.length, 1, 'Cancelling uninstall sends no request');
});
