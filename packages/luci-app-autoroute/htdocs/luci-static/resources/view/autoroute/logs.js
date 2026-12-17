'use strict';
'require view';
'require rpc';

const callStatus = rpc.declare({
	object: 'autoroute',
	method: 'status',
	expect: {}
});

return view.extend({
	load: function() {
		return callStatus().catch(function(err) {
			return { ok: false, error: String(err) };
		});
	},

	render: function(res) {
		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Sanitized Runtime Logs & Status')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Logs are strictly bounded in RAM and redacted (no secrets, URLs, cookies, or LAN client IPs).')),
			E('pre', { 'style': 'max-height:480px;overflow:auto;padding:10px;background:#f7f7f7;' },
				JSON.stringify(res || {}, null, 2))
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
