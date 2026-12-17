'use strict';
'require view';
'require rpc';
'require ui';

const callCacheList = rpc.declare({
	object: 'autoroute',
	method: 'cache_list',
	expect: {}
});

const callCacheClear = rpc.declare({
	object: 'autoroute',
	method: 'cache_clear',
	expect: {}
});

const callTestDomain = rpc.declare({
	object: 'autoroute',
	method: 'test_domain',
	params: [ 'domain' ],
	expect: {}
});

return view.extend({
	load: function() {
		return callCacheList().catch(function() {
			return { ok: false, data: { entries: [] } };
		});
	},

	render: function(res) {
		const entries = (res && res.data && res.data.entries) ? res.data.entries : [];
		const input = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'example.com'
		});
		const probeOut = E('pre', { 'style': 'margin-top:8px;white-space:pre-wrap;' }, '');

		const testBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': function() {
				const dom = (input.value || '').trim();
				if (!dom) return;
				probeOut.textContent = _('Probing...');
				callTestDomain(dom).then(function(r) {
					probeOut.textContent = JSON.stringify(r, null, 2);
				}).catch(function(e) {
					probeOut.textContent = String(e);
				});
			}
		}, _('Manual Probe'));

		const clearBtn = E('button', {
			'class': 'btn cbi-button cbi-button-negative',
			'click': function() {
				if (!window.confirm(_('Clear all dynamic cache entries and revoke dynamic rules?'))) return;
				callCacheClear().then(function() {
					ui.addNotification(null, E('p', _('Dynamic cache cleared.')));
					window.location.reload();
				});
			}
		}, _('Clear All Cache'));

		const rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('FQDN')),
				E('th', { 'class': 'th' }, _('State')),
				E('th', { 'class': 'th' }, _('Evidence Summary')),
				E('th', { 'class': 'th' }, _('Expires At'))
			])
		];

		entries.forEach(function(item) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, (item.key && item.key.fqdn) ? item.key.fqdn : '-'),
				E('td', { 'class': 'td' }, item.state || '-'),
				E('td', { 'class': 'td' }, (item.evidence && item.evidence.summary) ? item.evidence.summary : '-'),
				E('td', { 'class': 'td' }, item.expires_at || '-')
			]));
		});

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Dynamic Learning Cache')),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;' }, [ input, testBtn, clearBtn ]),
				probeOut
			]),
			E('table', { 'class': 'table' }, rows)
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
