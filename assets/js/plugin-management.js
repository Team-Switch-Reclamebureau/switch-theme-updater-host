document.querySelectorAll('[data-stuh-wp-plugin-icon]').forEach(function (image) {
	const base = `https://ps.w.org/${encodeURIComponent(image.dataset.stuhWpPluginIcon)}/assets/`;
	const files = ['icon-128x128.png', 'icon-128x128.jpg', 'icon.svg', 'icon-256x256.png', 'icon-256x256.jpg'];
	const loadNext = function () {
		const file = files.shift();
		if (file) {
			image.src = base + file;
		}
	};
	image.addEventListener('load', function () {
		image.hidden = false;
		image.previousElementSibling.hidden = true;
	}, { once: true });
	image.addEventListener('error', loadNext);
	loadNext();
});

document.querySelectorAll('.stuh-plugin-management').forEach(function (form) {
	const endpoint = form.getAttribute('action');
	const buttons = form.querySelectorAll('button[type="submit"]');
	const sites = Array.from(form.querySelectorAll('[name="client_ids[]"]:enabled'));
	const client = form.elements.namedItem('client_id');
	const operation = client && form.elements.namedItem('operation');
	const rowAction = client && form.querySelector('button[type="submit"]:not([value="verify"])');
	const progress = form.querySelector('.stuh-plugin-progress');
	const results = form.querySelector('.stuh-plugin-results');
	const selectAll = form.querySelector('.stuh-select-all');
	const source = form.elements.namedItem('source');
	const slug = form.elements.namedItem('slug');
	const catalogueSlug = form.querySelector('#stuh-catalogue-slug');
	const strings = stuhPluginManagement;
	let busy = false;

	buttons.forEach(button => { button.disabled = !client && !sites.length; });
	if (selectAll) {
		selectAll.disabled = !sites.length;
		selectAll.addEventListener('change', function () {
			sites.forEach(site => { site.checked = selectAll.checked; });
		});
		sites.forEach(site => site.addEventListener('change', function () {
			const selected = sites.filter(site => site.checked).length;
			selectAll.checked = selected === sites.length;
			selectAll.indeterminate = selected > 0 && selected < sites.length;
		}));
	}

	if (catalogueSlug) {
		const slugLabel = form.querySelector('label[for="stuh-plugin-slug"]');
		const catalogueLabel = form.querySelector('label[for="stuh-catalogue-slug"]');
		const updateSource = function () {
			const useCatalogue = source.value === 'catalogue';
			slug.disabled = slug.hidden = slugLabel.hidden = useCatalogue;
			catalogueSlug.disabled = catalogueSlug.hidden = catalogueLabel.hidden = !useCatalogue;
			catalogueSlug.required = useCatalogue;
		};
		source.addEventListener('change', updateSource);
		updateSource();
	}

	form.addEventListener('submit', async function (event) {
		event.preventDefault();
		if (busy || !form.reportValidity()) {
			return;
		}
		const selected = client ? [client] : sites.filter(site => site.checked);
		if (!selected.length) {
			progress.textContent = strings.select;
			return;
		}
		const fields = new URLSearchParams(new FormData(form));
		fields.delete('client_ids[]');
		const verifyOnly = event.submitter?.value === 'verify';
		if (!verifyOnly && fields.get('operation') === 'uninstall' && !window.confirm(strings.uninstall)) {
			return;
		}
		if (catalogueSlug && fields.get('source') === 'catalogue') {
			fields.set('slug', catalogueSlug.value);
		}

		busy = true;
		buttons.forEach(button => { button.disabled = true; });
		results.replaceChildren();
		progress.textContent = strings.progress;
		try {
			// One request per site keeps large selections out of a single PHP request.
			for (const site of selected) {
				fields.set('client_id', site.value);
				const result = document.createElement('li');
				result.textContent = `${site.dataset.site}: ${strings.progress}`;
				results.append(result);
				const request = async function (verify) {
					const body = new URLSearchParams(fields);
					if (verify) {
						body.set('verify', '1');
					}
					try {
						const response = await fetch(endpoint, { method: 'POST', body, credentials: 'same-origin' });
						const data = await response.json();
						return typeof data?.data?.message === 'string' ? data.data : null;
					} catch {
						return null;
					}
				};
				const action = verifyOnly ? null : await request(false);
				let observed = action;
				if (!action || action.verify) {
					result.textContent = `${site.dataset.site}: ${strings.verifying}`;
					const checked = await request(true);
					observed = checked;
					result.textContent = `${site.dataset.site}: ${checked?.message || strings.failed}`;
					if (action?.message) {
						result.textContent += ` (${action.message})`;
					}
				} else {
					result.textContent = `${site.dataset.site}: ${action.message}`;
				}
				if (rowAction && observed && Object.hasOwn(observed, 'active')) {
					const active = observed.active;
					rowAction.hidden = active === null;
					operation.value = active === true ? 'deactivate' : 'uninstall';
					rowAction.textContent = active === true ? strings.deactivate : strings.remove;
					form.closest('tr').querySelector('.stuh-package-active').textContent =
						active === null ? strings.absent : (active ? strings.active : strings.inactive);
				}
			}
			progress.textContent = strings.done;
		} finally {
			busy = false;
			buttons.forEach(button => { button.disabled = false; });
		}
	});
});
