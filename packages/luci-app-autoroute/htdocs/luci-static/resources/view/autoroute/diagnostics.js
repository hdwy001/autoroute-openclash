'use strict';
'require view';
'require rpc';
'require ui';

const callDoctor = rpc.declare({
	object: 'autoroute',
	method: 'doctor',
	expect: {}
});

const callRollback = rpc.declare({
	object: 'autoroute',
	method: 'rollback',
	expect: {}
});

return view.extend({
	load: function() {
		return callDoctor().catch(function(err) {
			return { ok: false, error: String(err) };
		});
	},

	render: function(res) {
		const reportText = JSON.stringify(res || {}, null, 2);

		const rollbackBtn = E('button', {
			'class': 'btn cbi-button cbi-button-negative',
			'click': function() {
				if (!window.confirm(_('Run precision rollback now? This clears dynamic providers and sets AutoRoute to OFF.'))) {
					return;
				}
				callRollback().then(function(r) {
					ui.addNotification(null, E('p', _('Rollback completed: ') + JSON.stringify(r)));
				});
			}
		}, _('Run Precision Rollback'));

		const exportBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			'click': function() {
				const blob = new Blob([ reportText ], { type: 'application/json' });
				const url = URL.createObjectURL(blob);
				const a = document.createElement('a');
				a.href = url;
				a.download = 'autoroute-sanitized-doctor.json';
				a.click();
				URL.revokeObjectURL(url);
			}
		}, _('Export Sanitized Report'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('System Diagnostics & Rollback')),
			E('div', { 'class': 'cbi-page-actions', 'style': 'margin-bottom:12px;' }, [ exportBtn, ' ', rollbackBtn ]),
			E('pre', { 'style': 'max-height:500px;overflow:auto;padding:10px;background:#f7f7f7;' }, reportText)
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
