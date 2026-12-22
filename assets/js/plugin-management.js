document.querySelectorAll('.stuh-plugin-management').forEach(function (form) {
	const submit = form.querySelector('button[type="submit"]');
	const sites = Array.from(form.querySelectorAll('[name="client_ids[]"]:enabled'));
	const progress = form.querySelector('.stuh-plugin-progress');
	const results = form.querySelector('.stuh-plugin-results');
	const selectAll = form.querySelector('.stuh-select-all');
	const source = form.elements.namedItem('source');
	const slug = form.elements.namedItem('slug');
	const catalogueSlug = form.querySelector('#stuh-catalogue-slug');
	const strings = stuhPluginManagement;
	let busy = false;

	submit.disabled = !sites.length;
	if (selectAll) {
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
		const selected = sites.filter(site => site.checked);
		if (!selected.length) {
			progress.textContent = strings.select;
			return;
		}
		const fields = new URLSearchParams(new FormData(form));
		fields.delete('client_ids[]');
		if (fields.get('operation') === 'uninstall' && !window.confirm(strings.uninstall)) {
			return;
		}
		if (fields.get('source') === 'catalogue') {
			fields.set('slug', catalogueSlug.value);
		}

		busy = submit.disabled = true;
		results.replaceChildren();
		progress.textContent = strings.progress;
		try {
			// One request per site keeps large selections out of a single PHP request.
			for (const site of selected) {
				fields.set('client_id', site.value);
				const result = document.createElement('li');
				result.textContent = `${site.dataset.site}: ${strings.progress}`;
				results.append(result);
				let data;
				try {
					const response = await fetch(form.action, { method: 'POST', body: fields, credentials: 'same-origin' });
					data = await response.json();
				} catch {
					// The operation may have run even if its response was lost.
				}
				result.textContent = `${site.dataset.site}: ${data?.data?.message || strings.failed}`;
			}
			progress.textContent = strings.done;
		} finally {
			busy = submit.disabled = false;
		}
	});
});
