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
		document: { querySelectorAll: () => [form], createElement: () => ({}) },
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
